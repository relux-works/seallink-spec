#!/usr/bin/env python3
"""
PoC 03 — Multi-Chain Isolation, LedgerBindingProfile & FencedJournal Partitioning Audit

Reproduces confirmed findings:
  - F-07 [HIGH]: FencedJournal cross-chain state contamination & continuity bypass:
      (a) admit_and_reserve() checks local replay/receipts/reservations BEFORE _check_journal()
          (seallink_verifier.py:8974 vs 8988), leaking Chain-A INVOKE_REPLAY/UNCERTAIN/ADMIT
          into Chain-B verifiers AND bypassing JOURNAL_FENCED / JOURNAL_LOST!
      (b) Public entrypoints (evaluate_seal, evaluate_single_use_seal, resolve_manifest,
          verify_origin_and_status, verify_assent, verify_contract_assents) omit _check_journal(),
          allowing cross-chain closure/manifest-head reads & writes AND leaving chain_scope=None
          so a subsequent verifier on Chain B silently inherits Chain A's journal state!
      (c) FencedJournal.replay_persisted_entries() (794-868) omits & resets chain_scope=None
          (persisted seallink-journal-entry/1 carries no (network, genesis)), allowing a restarted
          Chain-A journal to silently bind to Chain B and contaminate it with Chain-A state.
  - F-08 [HIGH]: Unregistered <slug>:<net> fail-closed gaps, hardcoded network=="main", &
      untrusted ChainView override of LedgerBindingProfile:
      (a) ColdNamecoinObserver.__init__ (nc_rpc_adapter.py:358-359) hardcodes `network == "main"`
          instead of `not profile.is_regtest`, allowing `clock_mode="regtest_deterministic"`
          on `"slchain:main"`, `"nmc:main"`, and `"testnet"` (violating SPEC-02 §1.2).
      (b) verify_origin_and_status (seallink_verifier.py:3865) omits `self.binding_profile is None`,
          failing to return CHAIN_MISMATCH on unregistered `"nmc:main"`.
      (c) verify_contract_assents (5855-5909) swallows CHAIN_MISMATCH (and CHAIN_OBSERVATION_VOID /
          CHAIN_UNHEALTHY) into CONTRACT_ASSENT_INVALID.
      (d) _name_expiry_blocks (1352-1355) lets untrusted `chain.raw["name_expiry_blocks"]`
          override `binding_profile.name_expiry_blocks` (extending expired mainnet names or
          prematurely expiring live names); LedgerBindingProfile also omits `recency_window_blocks`
          and does not enforce `voluntary_rebind_max_delay_blocks <= name_expiry_blocks - 1000`.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
from nc_rpc_adapter import ColdNamecoinObserver
from seallink_verifier import ChainView, FencedJournal, LedgerBindingProfile, Tier1Verifier

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
GENESIS_REG = "aa" * 32
GENESIS_ALT = "bb" * 32


def _comp_pk(sk_int: int) -> str:
    pt = sl._point_mul(sl._G, sk_int)
    assert pt is not None
    return (bytes([0x02 if pt[1] % 2 == 0 else 0x03]) + pt[0].to_bytes(32, "big")).hex()


def _bip340_keypair(seed_int: int) -> tuple[bytes, str]:
    sk = seed_int.to_bytes(32, "big")
    return sk, sl.xonly_pubkey(sk)


def _sign_env(payload: dict, sk: bytes, pk: str) -> dict:
    sig = sl.schnorr_sign(sl.signing_digest(payload), sk, b"\x00" * 32)
    return {"payload": payload, "signatures": {"policy": {"m": 1, "pks": [pk]}, "sigs": [{"pk": pk, "sig": sig}]}}


def _healthy_chain_dict(network: str, genesis: str, tip_h: int = 105, now_ts: int = 1_700_000_600) -> dict:
    tip_hash = "f1" * 32
    return {
        "network": network,
        "genesis": genesis,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now_ts - 30,
        "tip_first_sight": now_ts - 30,
        "tip_median_time_past": now_ts - 60,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now_ts,
        "clock_watermark": now_ts - 10,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {tip_hash: tip_h},
        "block_times": {str(tip_h): now_ts - 60},
        "names": {},
        "txs": {},
    }


# ---------------------------------------------------------------------------
# F-07a: admit_and_reserve reads journal state BEFORE _check_journal()
# ---------------------------------------------------------------------------

def test_f07a_admit_and_reserve_early_replay_bypasses_journal_checks() -> None:
    rcpt_sk, rcpt_pk = _bip340_keypair(401)
    iss_sk, iss_pk = _bip340_keypair(402)
    _, exec_pk = _bip340_keypair(403)
    iss_owner_pol = {"kind": "key", "pk": _comp_pk(404)}
    seal_pol = {"kind": "key", "pk": _comp_pk(405)}
    now_ts = 1_700_000_600

    # Build a valid invocation/grant targeting Chain B (main)
    gp = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "issuer": {
            "name": "id/alice",
            "registration": {"txid": "11" * 32, "vout": 0},
            "owner_policy": iss_owner_pol,
            "role_policy": {"m": 1, "pks": [iss_pk]},
        },
        "recipient": {"mode": "key", "key": rcpt_pk},
        "executor": {"name": "id/alice", "key": exec_pk},
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}],
        "recent_block": "22" * 32,
        "not_before_height": 100,
        "not_after_height": 200,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": "33" * 32, "vout": 0, "script_policy": seal_pol},
        },
    }
    g = _sign_env(gp, iss_sk, iss_pk)
    gid = sl.object_id(gp)
    inv_p = {
        "type": "seallink-invocation/1",
        "network": "main",
        "genesis": GENESIS_MAIN,
        "executor": {"name": "id/alice", "key": exec_pk},
        "action": "mail/read",
        "target": "mailbox:id/alice:work",
        "arguments": {"folder": "Inbox", "message_id": "m1"},
        "proof_path": [{"grant_id": gid, "issuance_txid": "44" * 32}],
        "nonce": "55" * 32,
        "iat": now_ts - 10,
        "exp": now_ts + 60,
    }
    inv = _sign_env(inv_p, rcpt_sk, rcpt_pk)
    inv_id = sl.object_id(inv_p)
    bundle = {"grants": [g]}
    ecfg = {"name": "id/alice", "key": exec_pk, "actions": ["mail/read"], "self_hosted": True}

    # Chain B verifier (main)
    v_main = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    chain_main = ChainView(_healthy_chain_dict("main", GENESIS_MAIN, tip_h=150, now_ts=now_ts))

    # Case 1: Journal is EXPLICITLY bound to Chain A (regtest) AND contains a nonce collision
    j_reg = FencedJournal("10" * 32, chain_scope=("regtest", GENESIS_REG))
    j_reg.nonces["55" * 32] = "ff" * 32  # Nonce recorded on regtest
    res1 = v_main.admit_and_reserve(inv, bundle, chain_main, j_reg, ecfg)
    assert res1.verdict == "REFUSE" and res1.refusal_code == "INVOKE_REPLAY", res1

    # Case 2: Journal is EXPLICITLY bound to Chain A (regtest) AND FENCED (write_token_active=False)
    #         AND LOST (witness_readable=False), with a cached receipt for inv_id -> returns ADMIT!!
    j_fenced_lost = FencedJournal("20" * 32, chain_scope=("regtest", GENESIS_REG))
    j_fenced_lost.write_token_active = False
    j_fenced_lost.witness_readable = False
    fake_receipt = {"payload": {"outcome": "executed", "type": "seallink-receipt/1"}, "signatures": {"policy": {"m": 1, "pks": [exec_pk]}, "sigs": []}}
    j_fenced_lost.receipts[inv_id] = fake_receipt
    res2 = v_main.admit_and_reserve(inv, bundle, chain_main, j_fenced_lost, ecfg)
    assert res2.verdict == "ADMIT" and res2.details.get("cached_receipt") is True, res2

    print(f"[CONFIRMED F-07a] Chain-B admit_and_reserve on Chain-A-bound journal: "
          f"(1) nonce leak -> {res1.refusal_code} (should be CHAIN_MISMATCH); "
          f"(2) Chain-A + FENCED + LOST journal with cached receipt -> {res2.verdict} (bypassed CHAIN_MISMATCH, JOURNAL_FENCED & JOURNAL_LOST!)")


# ---------------------------------------------------------------------------
# F-07b: Public entrypoints omit _check_journal() -> cross-chain read/write
# ---------------------------------------------------------------------------

def test_f07b_entrypoints_omit_check_journal() -> None:
    seal_pol = {"kind": "key", "pk": _comp_pk(501)}
    seal_spk, _ = sl.compile_script_policy(seal_pol)
    seal_obj = {"txid": "66" * 32, "vout": 0, "script_policy": seal_pol}
    subj_id = "77" * 32

    # Shared FencedJournal constructed WITHOUT chain_scope (the default!)
    shared_j = FencedJournal("30" * 32)
    assert shared_j.chain_scope is None

    # Chain A (regtest): seal is SPENT!
    ch_a_d = _healthy_chain_dict("regtest", GENESIS_REG)
    ch_a_d["txs"]["66" * 32] = {
        "confirmed_height": 100,
        "block_hash": "f1" * 32,
        "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 1000, "spent_by_txid": "88" * 32}},
    }
    ch_a_d["txs"]["88" * 32] = {
        "confirmed_height": 101,
        "block_hash": "f1" * 32,
        "inputs": [{"prev_txid": "66" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": []}],
        "outputs": {},
    }
    v_reg = Tier1Verifier(pinned_network="regtest", pinned_genesis=GENESIS_REG)
    state_a, err_a, jw_a = v_reg.evaluate_seal(seal_obj, ChainView(ch_a_d), journal=shared_j, subject_id=subj_id)
    assert err_a == "SEAL_SPENT" and jw_a is not None
    # BUG 1: shared_j wrote a closure on Chain A, yet chain_scope is STILL None!
    assert shared_j.chain_scope is None

    # Chain B (main): seal is SPENT on Chain B too; passing a journal ALREADY bound to Chain A (regtest)
    # to v_main.evaluate_seal() MUST refuse CHAIN_MISMATCH — instead it writes Chain-B closure into Chain-A's journal!
    ch_b_d = _healthy_chain_dict("main", GENESIS_MAIN)
    ch_b_d["txs"]["66" * 32] = {
        "confirmed_height": 100,
        "block_hash": "f1" * 32,
        "outputs": {"0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 1000, "spent_by_txid": "99" * 32}},
    }
    ch_b_d["txs"]["99" * 32] = {
        "confirmed_height": 101,
        "block_hash": "f1" * 32,
        "inputs": [{"prev_txid": "66" * 32, "prev_vout": 0, "script_sig_hex": "", "witness": []}],
        "outputs": {},
    }
    v_main = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    # (1) First, bind shared_j explicitly to Chain B — succeeds even though Chain A already wrote closures into it!
    assert shared_j.bind_chain("main", GENESIS_MAIN) is None
    assert len(shared_j.closures) >= 1  # Chain-B now holds Chain-A's closure!

    # (2) Second, even when j_bound_a IS ALREADY bound to Chain A (regtest), v_main.evaluate_seal()
    #     writes a Chain-B closure straight into Chain-A's journal without CHAIN_MISMATCH!
    j_bound_a = FencedJournal("31" * 32, chain_scope=("regtest", GENESIS_REG))
    _, err_b, jw_b = v_main.evaluate_seal(seal_obj, ChainView(ch_b_d), journal=j_bound_a, subject_id="88" * 32)
    assert err_b == "SEAL_SPENT" and jw_b is not None and j_bound_a.pos == 1
    assert j_bound_a.chain_scope == ("regtest", GENESIS_REG)  # Chain B mutated Chain A's bound journal!

    # (3) Third, resolve_manifest() omits _check_journal(): Chain B writes manifest-head into Chain-A-bound journal!
    man_obj = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
    }
    man_sha = sl.content_addr(man_obj)
    owner_pol = {"kind": "key", "pk": _comp_pk(502)}
    owner_spk, _ = sl.compile_script_policy(owner_pol)
    nspk = sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=b"id/alice", rand=b"\x01" * 16,
                                 value=sl.jcs_encode({"m": {"h": man_sha, "s": 1}}))
    nrec_b = {
        "registration": {"txid": "51" * 32, "vout": 0},
        "owner_policy": owner_pol,
        "_value_obj": {"m": {"h": man_sha, "s": 1}},
        "_target_update_idx": 0,
        "updates": [{"txid": "51" * 32, "vout": 0, "confirmed_height": 100, "output_script_hex": nspk.hex(), "owner_policy": owner_pol}],
    }
    man_res, man_err = v_main.resolve_manifest("id/alice", nrec_b, {"id/alice": man_obj}, ChainView(ch_b_d), j_bound_a, record_head=True)
    assert man_err is None and man_res is not None and j_bound_a.pos == 2, (man_err, j_bound_a.pos)

    print("[CONFIRMED F-07b] evaluate_seal() & resolve_manifest() omit _check_journal(): "
          "(1) Chain-A write leaves chain_scope=None so Chain-B silently binds contaminated journal; "
          "(2) even with chain_scope=(regtest, GENESIS_REG), Chain-B evaluate_seal() & resolve_manifest() "
          "mutate Chain-A's journal (pos=0 -> 2) without CHAIN_MISMATCH")


# ---------------------------------------------------------------------------
# F-07c: replay_persisted_entries() resets chain_scope = None across restart
# ---------------------------------------------------------------------------

def test_f07c_replay_persisted_entries_drops_chain_scope() -> None:
    ext_w: dict = {}
    j_orig = FencedJournal("40" * 32, external_witness=ext_w, write_token=1, chain_scope=("regtest", GENESIS_REG))
    j_orig.append("nonce", {"nonce": "aa" * 32, "invocation_id": "bb" * 32, "expires_at": 2_000_000_000, "scope": "auth"})
    j_orig.record_closure({"subject_kind": "grant", "subject_id": "cc" * 32}, "SEAL_SPENT", observed_at=1_700_000_000, observed_height=100)
    persisted = copy.deepcopy(j_orig.entries)

    # Restart / replay persisted entries
    j_replayed = FencedJournal.replay_persisted_entries("40" * 32, persisted, external_witness=ext_w, write_token=1)
    assert j_replayed.chain_scope is None, f"Expected chain_scope=None after replay, got {j_replayed.chain_scope}"

    # Now a Chain-B (main) verifier checks journal continuity -> silently binds Chain-A's persisted journal to Chain B!
    v_main = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    err = v_main._check_journal(j_replayed)
    assert err is None and j_replayed.chain_scope == ("main", GENESIS_MAIN)
    assert "aa" * 32 in j_replayed.nonces and len(j_replayed.closures) >= 1
    print("[CONFIRMED F-07c] FencedJournal.replay_persisted_entries() resets chain_scope=None; "
          "Chain-B (main) verifier silently binds replayed Chain-A (regtest) journal & inherits all Chain-A nonces/closures")


# ---------------------------------------------------------------------------
# F-08: Unregistered <slug>:<net> fail-closed gaps, hardcoded network=="main",
#       and untrusted chain.raw["name_expiry_blocks"] override
# ---------------------------------------------------------------------------

def test_f08_multichain_isolation_and_profile_gaps() -> None:
    # (a) ColdNamecoinObserver.__init__ hardcodes `network == "main"` instead of `not profile.is_regtest`
    dummy_rpc = lambda m, *a: {}
    try:
        ColdNamecoinObserver(dummy_rpc, [], network="main", clock_mode="regtest_deterministic")
        raise AssertionError("main should reject regtest_deterministic")
    except ValueError:
        pass
    # Non-regtest chain-qualified networks & testnet are SILENTLY ACCEPTED with regtest_deterministic!
    for bad_net in ("slchain:main", "nmc:main", "testnet"):
        obs = ColdNamecoinObserver(dummy_rpc, [], network=bad_net, clock_mode="regtest_deterministic")
        assert obs.clock_mode == "regtest_deterministic"

    # (b) verify_origin_and_status omits `self.binding_profile is None` check on unregistered `nmc:main`
    v_unreg = Tier1Verifier(pinned_network="nmc:main", pinned_genesis=GENESIS_ALT)
    assert v_unreg.binding_profile is None
    iss_sk, iss_pk = _bip340_keypair(601)
    _, subj_pk = _bip340_keypair(605)
    iss_owner = {"kind": "key", "pk": _comp_pk(602)}
    orig_p = {
        "type": "seallink-origin/1",
        "network": "nmc:main",
        "genesis": GENESIS_ALT,
        "origin_class": "person",
        "issuer": {
            "name": "id/registrar",
            "registration": {"txid": "12" * 32, "vout": 0},
            "owner_policy": iss_owner,
            "role_policy": {"m": 1, "pks": [iss_pk]},
        },
        "request_sha256": "ab" * 32,
        "subject_initial_key": subj_pk,
        "binding_seal": {"txid": "15" * 32, "vout": 0, "script_policy": {"kind": "key", "pk": _comp_pk(606)}},
        "status_seal": {"txid": "13" * 32, "vout": 0, "script_policy": {"kind": "key", "pk": _comp_pk(604)}},
        "claims": {
            "intended_name": "id/subject",
            "intended_owner_policy": {"kind": "key", "pk": _comp_pk(603)},
        },
        "name_recovery": {"mode": "none"},
    }
    orig_env = _sign_env(orig_p, iss_sk, iss_pk)
    ch_unreg = ChainView(_healthy_chain_dict("nmc:main", GENESIS_ALT))
    _, o_err = v_unreg.verify_origin_and_status({"origin": orig_env}, ch_unreg)
    # Passed Step 8 schema check AND skipped CHAIN_MISMATCH at line 3865 -> returned ORIGIN_UNVERIFIED instead!
    assert o_err == "ORIGIN_UNVERIFIED", f"Expected ORIGIN_UNVERIFIED (bypassed CHAIN_MISMATCH), got {o_err}"

    # (c) verify_contract_assents swallows CHAIN_MISMATCH into CONTRACT_ASSENT_INVALID (full schema enforcement!)
    p1_sk, p1_pk = _bip340_keypair(610)
    _, p2_pk = _bip340_keypair(611)
    pair = sorted([_comp_pk(612), _comp_pk(613)])
    contract_obj = {
        "type": "seallink-contract/1",
        "network": "nmc:main",
        "genesis": GENESIS_ALT,
        "profile": "generic/v1",
        "contract_salt": "cd" * 32,
        "parties": [
            {"party_id": "p1", "role": "buyer", "signing_policy": {"m": 1, "pks": [p1_pk]}},
            {"party_id": "p2", "role": "seller", "signing_policy": {"m": 1, "pks": [p2_pk]}},
        ],
        "window": {"not_before_height": 1, "not_after_height": 500},
        "clause_commitments": ["ab" * 32],
        "seal": {
            "txid": "14" * 32,
            "vout": 0,
            "script_policy": {"kind": "branch", "template": "both_of_2", "keys": {"a": pair[0], "b": pair[1]}},
        },
    }
    assent_p = {
        "type": "seallink-assent/1",
        "network": "nmc:main",
        "genesis": GENESIS_ALT,
        "target_type": "seallink-contract/1",
        "target_id": sl.object_id(contract_obj),
        "party_id": "p1",
        "party_role": "buyer",
        "issued_at": 1_700_000_000,
        "expires_at": 1_700_003_600,
        "nonce": "ef" * 32,
    }
    assent_env = _sign_env(assent_p, p1_sk, p1_pk)
    r_assent = v_unreg.verify_assent(assent_env, contract_obj, None, ch_unreg)
    r_ca = v_unreg.verify_contract_assents(contract_obj, [assent_env], None, ch_unreg)
    assert r_assent.refusal_code == "CHAIN_MISMATCH", r_assent
    assert r_ca.refusal_code == "CONTRACT_ASSENT_INVALID", r_ca

    # (d) Untrusted chain.raw["name_expiry_blocks"] overrides binding_profile.name_expiry_blocks!
    v_main = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN)
    owner_pol = {"kind": "key", "pk": _comp_pk(700)}
    owner_spk, _ = sl.compile_script_policy(owner_pol)
    nspk = sl.encode_name_output("NAME_FIRSTUPDATE", owner_spk, name=b"id/stale", rand=b"\x02" * 16, value=b'{}')
    # Confirmed at height 100, tip is 40000 -> 40000 >= 100 + 36000 -> MUST be NAME_EXPIRED on main!
    ch_exp_d = _healthy_chain_dict("main", GENESIS_MAIN, tip_h=40000)
    ch_exp_d["names"]["id/stale"] = {
        "registration": {"txid": "90" * 32, "vout": 0},
        "history_truncated": False,
        "updates": [{
            "txid": "90" * 32,
            "vout": 0,
            "op": "NAME_FIRSTUPDATE",
            "confirmed_height": 100,
            "output_script_hex": nspk.hex(),
            "owner_policy": owner_pol,
            "firstupdate_self_funded": True,
        }],
    }
    _, exp_err = v_main.resolve_name("id/stale", ChainView(ch_exp_d))
    assert exp_err == "NAME_EXPIRED", exp_err
    # Inject untrusted `name_expiry_blocks` into ChainView -> resurrects expired mainnet name!
    ch_override_d = copy.deepcopy(ch_exp_d)
    ch_override_d["name_expiry_blocks"] = 999_999
    nrec_res, res_err = v_main.resolve_name("id/stale", ChainView(ch_override_d))
    assert res_err is None and nrec_res is not None, res_err

    # Also verify LedgerBindingProfile omits recency_window_blocks and accepts delay > D - 1000
    bad_prof = LedgerBindingProfile(
        network="slchain:main",
        is_regtest=False,
        name_expiry_blocks=2000,
        voluntary_rebind_max_delay_blocks=50000,  # > D - 1000 (1000), violates SPEC-02 §1.2!
        supports_namecoin_spv=False,
    )
    v_custom = Tier1Verifier(pinned_network="slchain:main", pinned_genesis=GENESIS_ALT, extra_binding_profiles={"slchain:main": bad_prof})
    assert not hasattr(bad_prof, "recency_window_blocks")
    assert v_custom.binding_profile.voluntary_rebind_max_delay_blocks == 50000

    print(f"[CONFIRMED F-08] (a) ColdNamecoinObserver allows regtest_deterministic on slchain:main/nmc:main/testnet; "
          f"(b) verify_origin_and_status on unregistered nmc:main -> {o_err} (not CHAIN_MISMATCH); "
          f"(c) verify_contract_assents swallows {r_assent.refusal_code} -> {r_ca.refusal_code}; "
          f"(d) chain.raw['name_expiry_blocks']=999999 resurrects expired mainnet name (NAME_EXPIRED -> resolved)!")


if __name__ == "__main__":
    test_f07a_admit_and_reserve_early_replay_bypasses_journal_checks()
    test_f07b_entrypoints_omit_check_journal()
    test_f07c_replay_persisted_entries_drops_chain_scope()
    test_f08_multichain_isolation_and_profile_gaps()
    print("PoC 03 ALL CHECKS PASSED")
