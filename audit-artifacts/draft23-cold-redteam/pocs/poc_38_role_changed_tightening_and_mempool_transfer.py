#!/usr/bin/env python3
"""
PoC for F-38 (H2-04, Class II HIGH + Class I MEDIUM):
`NAME_ROLE_CHANGED` tightening (`max(retired_before_height)`) omitted from SPEC-06:212,
and mempool transfer handling contradiction + non-`SIGHASH_ALL` bypass in `resolve_role_policy`.

Demonstrates:
  (1) `FencedJournal.record_closure` with `NAME_ROLE_CHANGED` retains `max(retired_before_height)`:
      recording `100 -> 105 -> 102` retains `105` (and skips writing `102`), whereas
      `spec/SPEC-06-grants-and-delegation.md:212` mentions ONLY `min(cutoff_height)` and omits
      `retired_before_height` entirely!
      - Negative control: `CRED_ISSUER_CLOSED` tightens in the opposite direction via
        `min(cutoff_height)` (`100 -> 95 -> 98` retains `95`).
  (2a) `SIGHASH_ALL` (`0x01`) mempool transfer `P1 -> P2` returns `(None, 'NAME_OWNER_MISMATCH')`
       (`seallink_verifier.py:3499-3513`), contradicting `SPEC-02:150` (`owner_authored` requires
       `new_spk == prev_spk`) vs `SPEC-02:154` ("owner-authored (`SIGHASH_ALL`) mempool
       `OP_NAME_UPDATE` that ... transfers").
  (2b) Consensus-valid non-`SIGHASH_ALL` (`0x81`, `SIGHASH_ALL|ANYONECANPAY`) mempool transfer
       `P1 -> P2` is SILENTLY IGNORED (`seallink_verifier.py:3499-3503`: `if auth_m != "yes": continue`)
       -> `resolve_role_policy` returns `({'m': 1, 'pks': [pk_grant_x]}, None)` (**ADMIT!**)!
  - Negative controls for (2):
      * Clean confirmed `u0` with empty `mempool_updates=[]` admits `P1`'s `grant` policy.
      * `SIGHASH_ALL` (`0x01`) mempool self-update (`P1 -> P1`) changing `link.grant` to a new key
        returns `(None, 'NAME_ROLE_CHANGED')`.
"""
from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def make_base_chain(tip_h: int = 20) -> dict:
    now = 1750000000
    tip_hash = h32(f"poc38-blk-{tip_h}")
    return {
        "network": "main",
        "genesis": GENESIS_MAIN,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 60,
        "tip_median_time_past": now - 120,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 10,
        "clock_source": "operational_persisted",
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash},
            "end": {"height": tip_h, "hash": tip_hash},
        },
        "blocks": {tip_hash: tip_h},
        "block_times": {str(tip_h): now - 120},
        "txs": {},
        "names": {},
        "name_registrations": {},
        "manifests": {},
    }


def main() -> None:
    fu_txid = h32("poc38-fu")

    # ==========================================================================
    # PART 1: FencedJournal NAME_ROLE_CHANGED retains max(retired_before_height),
    #         omitted from SPEC-06:212
    # ==========================================================================
    spec06_txt = (REPO_ROOT / "spec" / "SPEC-06-grants-and-delegation.md").read_text(encoding="utf-8")
    assert "min(cutoff_height)" in spec06_txt, "SPEC-06 should document min(cutoff_height)"
    assert "retired_before_height" not in spec06_txt, "SPEC-06 omits retired_before_height tightening rule"
    print("[1-spec] SPEC-06 mentions min(cutoff_height)=True, retired_before_height=False")

    j = sv.FencedJournal(h32("poc38-j"), chain_scope=("main", GENESIS_MAIN))
    rsubj = {
        "subject_kind": "role",
        "name": "id/issuer",
        "registration": {"txid": fu_txid, "vout": 0},
        "role": "grant",
        "policy_sha256": h32("p1"),
    }
    e1 = j.record_closure({**rsubj, "retired_before_height": 100}, "NAME_ROLE_CHANGED", observed_at=1750000000, observed_height=99)
    e2 = j.record_closure({**rsubj, "retired_before_height": 105}, "NAME_ROLE_CHANGED", observed_at=1750000001, observed_height=104)
    e3 = j.record_closure({**rsubj, "retired_before_height": 102}, "NAME_ROLE_CHANGED", observed_at=1750000002, observed_height=105)
    cl_role = j.lookup_closure(rsubj, cause="NAME_ROLE_CHANGED")
    rbh = cl_role["subject"]["retired_before_height"]
    print(f"[1] FencedJournal NAME_ROLE_CHANGED (100->105->102): retained={rbh}, writes={(e1 is not None, e2 is not None, e3 is not None)}")
    assert rbh == 105
    assert e1 is not None and e2 is not None and e3 is None

    # Negative control for Part 1: CRED_ISSUER_CLOSED tightens via min(cutoff_height) (100 -> 95 -> 98 => 95)
    csubj = {
        "subject_kind": "role",
        "name": "id/issuer",
        "registration": {"txid": fu_txid, "vout": 0},
        "role": "cred",
        "policy_sha256": h32("p-cred"),
    }
    c1 = j.record_closure({**csubj, "cutoff_height": 100}, "CRED_ISSUER_CLOSED", observed_at=1750000010, observed_height=100)
    c2 = j.record_closure({**csubj, "cutoff_height": 95}, "CRED_ISSUER_CLOSED", observed_at=1750000011, observed_height=101)
    c3 = j.record_closure({**csubj, "cutoff_height": 98}, "CRED_ISSUER_CLOSED", observed_at=1750000012, observed_height=102)
    cl_cred = j.lookup_closure(csubj, cause="CRED_ISSUER_CLOSED")
    ch_ret = cl_cred["subject"]["cutoff_height"]
    print(f"[1-neg] FencedJournal CRED_ISSUER_CLOSED (100->95->98): retained={ch_ret}, writes={(c1 is not None, c2 is not None, c3 is not None)}")
    assert ch_ret == 95
    assert c1 is not None and c2 is not None and c3 is None

    # ==========================================================================
    # PART 2: Mempool transfer SIGHASH_ALL (2a) vs non-SIGHASH_ALL 0x81 bypass (2b)
    # ==========================================================================
    sk_p1 = sl.deterministic_privkey("poc38-p1")
    pk_p1 = sl.compressed_pubkey(sk_p1)
    pol_p1 = {"kind": "key", "pk": pk_p1}
    spk_p1, _ = sl.compile_script_policy(pol_p1)

    sk_p2 = sl.deterministic_privkey("poc38-p2")
    pk_p2 = sl.compressed_pubkey(sk_p2)
    pol_p2 = {"kind": "key", "pk": pk_p2}
    spk_p2, _ = sl.compile_script_policy(pol_p2)

    pk_grant_x = sl.xonly_pubkey(sl.deterministic_privkey("poc38-grant"))
    pk_grant2_x = sl.xonly_pubkey(sl.deterministic_privkey("poc38-grant2"))
    val_g1 = sl.jcs_encode({"link": {"grant": pk_grant_x}})
    val_g2 = sl.jcs_encode({"link": {"grant": pk_grant2_x}})

    blk10 = h32("poc38-b10")
    ch_base = make_base_chain(tip_h=20)
    ch_base["blocks"][blk10] = 10
    u0 = {
        "txid": fu_txid,
        "vout": 0,
        "op": "NAME_FIRSTUPDATE",
        "confirmed_height": 10,
        "block_hash": blk10,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_p1, name=b"id/issuer", rand=b"\x01" * 20, value=val_g1).hex(),
        "owner_policy": pol_p1,
        "firstupdate_self_funded": True,
    }
    v_def = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, operator_min_depth=1)

    # (2a) SIGHASH_ALL (0x01) mempool transfer P1 -> P2 returns NAME_OWNER_MISMATCH
    ch_2a = copy.deepcopy(ch_base)
    mu_all = {
        "txid": h32("poc38-mp-all"),
        "vout": 0,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_p2, name=b"id/issuer", value=val_g1).hex(),
        "owner_policy": pol_p2,
        "prev_input": {"txid": fu_txid, "vout": 0, "witness_policy": pol_p1, "sighash_bytes": [0x01]},
    }
    ch_2a["names"]["id/issuer"] = {"registration": {"txid": fu_txid, "vout": 0}, "updates": [u0], "mempool_updates": [mu_all]}
    ch_2a["name_registrations"]["id/issuer"] = [ch_2a["names"]["id/issuer"]]
    nr_2a, err_rn_2a = v_def.resolve_name("id/issuer", sv.ChainView(ch_2a))
    assert err_rn_2a is None
    res_2a = v_def.resolve_role_policy(nr_2a, "grant")
    print(f"[2a] SIGHASH_ALL (0x01) mempool transfer P1->P2: {res_2a}")
    assert res_2a == (None, "NAME_OWNER_MISMATCH")

    # (2b) Consensus-valid non-SIGHASH_ALL (0x81) mempool transfer P1 -> P2 is SILENTLY IGNORED -> ADMIT!
    ch_2b = copy.deepcopy(ch_base)
    mu_nonall = copy.deepcopy(mu_all)
    mu_nonall["txid"] = h32("poc38-mp-0x81")
    mu_nonall["prev_input"]["sighash_bytes"] = [0x81]
    ch_2b["names"]["id/issuer"] = {"registration": {"txid": fu_txid, "vout": 0}, "updates": [u0], "mempool_updates": [mu_nonall]}
    ch_2b["name_registrations"]["id/issuer"] = [ch_2b["names"]["id/issuer"]]
    nr_2b, err_rn_2b = v_def.resolve_name("id/issuer", sv.ChainView(ch_2b))
    assert err_rn_2b is None
    res_2b = v_def.resolve_role_policy(nr_2b, "grant")
    print(f"[2b] EXPLOIT non-SIGHASH_ALL (0x81) mempool transfer P1->P2: {res_2b}")
    assert res_2b == ({"m": 1, "pks": [pk_grant_x]}, None)

    # Negative control 2-neg-1: clean confirmed name with no mempool updates ADMITS grant policy
    ch_clean = copy.deepcopy(ch_base)
    ch_clean["names"]["id/issuer"] = {"registration": {"txid": fu_txid, "vout": 0}, "updates": [u0], "mempool_updates": []}
    ch_clean["name_registrations"]["id/issuer"] = [ch_clean["names"]["id/issuer"]]
    nr_clean, _ = v_def.resolve_name("id/issuer", sv.ChainView(ch_clean))
    res_clean = v_def.resolve_role_policy(nr_clean, "grant")
    print(f"[2-neg-1] Clean confirmed name (no mempool): {res_clean}")
    assert res_clean == ({"m": 1, "pks": [pk_grant_x]}, None)

    # Negative control 2-neg-2: SIGHASH_ALL mempool self-update rotating grant key -> NAME_ROLE_CHANGED
    ch_rot = copy.deepcopy(ch_base)
    mu_rot = {
        "txid": h32("poc38-mp-rot"),
        "vout": 0,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_p1, name=b"id/issuer", value=val_g2).hex(),
        "owner_policy": pol_p1,
        "prev_input": {"txid": fu_txid, "vout": 0, "witness_policy": pol_p1, "sighash_bytes": [0x01]},
    }
    ch_rot["names"]["id/issuer"] = {"registration": {"txid": fu_txid, "vout": 0}, "updates": [u0], "mempool_updates": [mu_rot]}
    ch_rot["name_registrations"]["id/issuer"] = [ch_rot["names"]["id/issuer"]]
    nr_rot, _ = v_def.resolve_name("id/issuer", sv.ChainView(ch_rot))
    res_rot = v_def.resolve_role_policy(nr_rot, "grant")
    print(f"[2-neg-2] SIGHASH_ALL mempool self-update rotating grant key: {res_rot}")
    assert res_rot == (None, "NAME_ROLE_CHANGED")

    print("PASS: poc_38_role_changed_tightening_and_mempool_transfer")


if __name__ == "__main__":
    main()
