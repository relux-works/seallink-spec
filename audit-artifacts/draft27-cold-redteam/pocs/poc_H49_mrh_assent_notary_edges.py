#!/usr/bin/env python3
"""PoC for H-49 [LOW-MEDIUM] — Class I (FencedJournal.from_dict unvalidated :mrh=
key-vs-subject mismatch & NotaryAct target_sha256 binding asymmetry) + Class II
(Assent party_name L41 vs L43 contradiction & unsigned underflow freshness formula)
+ Class III (anchor_height == 0 & min_log_root_height == 0 non-falsy in tools/)
on unmodified bff37882.
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H49:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H49-h:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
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
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _w_input(ch: dict[str, Any]) -> dict[str, Any]:
    ki = ch["_fund_k"]
    return sv.make_segwit_input(
        ch["_fund_txid"], 0, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"]
    )


def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": [_w_input(ch)],
        "outputs": outs,
    }


def _add_name(
    ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]
) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748100)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    ka_o, ka_g, ka_not = _kp("a-o"), _kp("a-g"), _kp("a-not")
    kb_o, kb_g = _kp("b-o"), _kp("b-g")
    reg_a, reg_b = {"txid": _h32("reg-a"), "vout": 0}, {"txid": _h32("reg-b"), "vout": 0}
    _add_name(ch, "id/alice", reg_a, ka_o["owner_pol"], {"link": {"grant": ka_g["xonly"], "notary": ka_not["xonly"]}})
    _add_name(ch, "id/bob", reg_b, kb_o["owner_pol"], {"link": {"grant": kb_g["xonly"]}})

    # =========================================================================
    # PART 1: log_seal :mrh= key parsing, min_log_root_height == 0 non-falsy,
    # multi-scope min(cutoff_height), & from_dict unvalidated key-vs-subject mismatch
    # =========================================================================
    lid = _h32("log-49")
    # 1a. _closure_subject_key preserves :mrh=0 (NOT falsy!)
    k_mrh0 = sv._closure_subject_key(
        {"cutoff_height": 100, "log_id": lid, "min_log_root_height": 0, "name": "id/alice", "registration": reg_a, "subject_kind": "log_seal"},
        "CRED_ISSUER_CLOSED",
    )
    assert k_mrh0.endswith(":mrh=0"), k_mrh0

    # 1b. FencedJournal.from_dict silently accepts malformed (:mrh=abc) and conflicting (:mrh=50 vs subject.min_log_root_height=100) keys!
    j_seed = sv.FencedJournal.from_dict(
        {
            "chain_scope": ["main", GENESIS],
            "closures": {
                f"log_seal:CRED_ISSUER_CLOSED:id/alice:{reg_a['txid']}:0:{lid}:mrh=abc": {
                    "cause": "CRED_ISSUER_CLOSED",
                    "observed_at": ch["now"],
                    "subject": {"cutoff_height": 200, "log_id": lid, "min_log_root_height": 50, "name": "id/alice", "registration": reg_a, "subject_kind": "log_seal"},
                },
                f"log_seal:CRED_ISSUER_CLOSED:id/alice:{reg_a['txid']}:0:{lid}:mrh=50": {
                    "cause": "CRED_ISSUER_CLOSED",
                    "observed_at": ch["now"],
                    "subject": {"cutoff_height": 150, "log_id": lid, "min_log_root_height": 100, "name": "id/alice", "registration": reg_a, "subject_kind": "log_seal"},
                },
                f"log_seal:CRED_ISSUER_CLOSED:id/alice:{reg_a['txid']}:0:*": {
                    "cause": "CRED_ISSUER_CLOSED",
                    "observed_at": ch["now"],
                    "subject": {"cutoff_height": 300, "name": "id/alice", "registration": reg_a, "subject_kind": "log_seal"},
                },
            },
            "journal_id": _h32("j-mrh"),
        }
    )
    # Positive finding: malformed/conflicting keys do NOT trip store_readable = False!
    assert j_seed.check_continuity() is None, j_seed.check_continuity()
    # Multi-scope lookup takes min(cutoff_height) across ALL applicable scopes (log_root_height=120 matches 50, 100, and unbounded -> min(200,150,300)=150;
    # log_root_height=75 matches 50 and unbounded -> min(200,300)=200; log_root_height=25 matches only unbounded -> 300)!
    pin_a = {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a}
    assert v._log_seal_freeze_for_issuer(pin_a, lid, _clean_ch(ch), journal=j_seed, log_root_height=120) == (150, None)
    assert v._log_seal_freeze_for_issuer(pin_a, lid, _clean_ch(ch), journal=j_seed, log_root_height=75) == (200, None)
    assert v._log_seal_freeze_for_issuer(pin_a, lid, _clean_ch(ch), journal=j_seed, log_root_height=25) == (300, None)
    print("[PASS] H-49 Part 1 (CLASS I/II): from_dict silently accepted malformed :mrh=abc & conflicting :mrh=50/100 keys (check_continuity()=None); _closure_subject_key preserves :mrh=0; multi-scope takes min()!")

    # =========================================================================
    # PART 2: Assent party_name L41 vs L43 contradiction, anchor_height == 0
    # non-falsy, & issued_at = anchor_block_time + 3600 negative subtraction
    # =========================================================================
    contract = {
        "clause_commitments": [_h32("cl-49")],
        "contract_salt": _h32("cs-49"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a}, "party_id": "p1", "role": "issuer", "signing_policy": {"m": 1, "pks": [ka_g["xonly"]]}},
            {"name_pin": {"name": "id/bob", "owner_policy": kb_o["owner_pol"], "registration": reg_b}, "party_id": "p2", "role": "recipient", "signing_policy": {"m": 1, "pks": [kb_g["xonly"]]}},
        ],
        "profile": "seallink/service-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(contract)
    # 2a. Named autonomous party OMITTING party_name ADMITS in tools/ (matching L41, contradicting L43 Step (7)!)
    a_no_pname = sl.sign_envelope(
        {
            "expires_at": ch["now"] + 3600, "genesis": GENESIS, "issued_at": ch["now"] - 60, "network": "main",
            "nonce": _h32("n-nopn"), "party_id": "p1", "party_role": "issuer",
            "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [ka_g["sk"]],
    )
    assert v.verify_assent(a_no_pname, contract, None, _clean_ch(ch)).verdict == "ADMIT"
    # Negative control: mismatched party_name REFUSES CONTRACT_ASSENT_INVALID!
    a_bad_pname = sl.sign_envelope({**a_no_pname["payload"], "party_name": "id/bob"}, [ka_g["sk"]])
    assert v.verify_assent(a_bad_pname, contract, None, _clean_ch(ch)).refusal_code == "CONTRACT_ASSENT_INVALID"

    # 2b. anchor_height == 0 (with anchor_time) is NOT falsy -> refuses NAME_HISTORY_UNAVAILABLE / CONTRACT_ASSENT_INVALID (never skips anchoring!)
    r_ah0 = v.verify_assent(a_no_pname, contract, None, _clean_ch(ch), anchor_height=0, anchor_time=ch["now"])
    assert r_ah0.verdict == "REFUSE", r_ah0

    # 2c. Anchored assent with issued_at = anchor_block_time + 3600 (within 7200s slack -> anchor_block_time - issued_at = -3600 < 0!)
    # ADMITS in Python signed arithmetic (would underflow uint64 in naive Go/Rust implementing SPEC-05 §2.2 L51 literally!)
    anc_h = 749500
    anc_t = ch["block_times"][str(anc_h)]
    a_future_slack = sl.sign_envelope(
        {
            "expires_at": anc_t + 10000, "genesis": GENESIS, "issued_at": anc_t + 3600, "network": "main",
            "nonce": _h32("n-slack"), "party_id": "p1", "party_role": "issuer",
            "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [ka_g["sk"]],
    )
    assert anc_t - a_future_slack["payload"]["issued_at"] == -3600
    a_slack_tx = _h32("a-slack-0x01")
    _add_tx(ch, a_slack_tx, anc_h - 1, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(a_future_slack)).hex())
    assert v.verify_assent(
        a_future_slack, contract, None, _clean_ch(ch),
        anchor_height=anc_h, anchor_time=anc_t, assent_anchor_txid=a_slack_tx,
    ).verdict == "ADMIT"
    print("[PASS] H-49 Part 2 (CLASS II/III): Named assent omitting party_name ADMITS (L41 vs L43); anchor_height==0 NOT falsy; issued_at=anchor_time+3600 (-3600 signed delta) ADMITS!")

    # =========================================================================
    # PART 3 (CLASS I ASYMMETRY): NotaryAct target_sha256 binding
    # contract-ruling enforces target_sha256 == details.contract_id (WIRE_MEMBER),
    # while fact-attestation & child-within-parent ADMIT mismatched target_sha256!
    # =========================================================================
    n_pin = {"name": "id/alice", "owner_policy": ka_o["owner_pol"], "registration": reg_a, "role_policy": {"m": 1, "pks": [ka_not["xonly"]]}}
    na_ruling_bad = sl.sign_envelope(
        {
            "act_kind": "contract-ruling", "attested_at": ch["now"] - 60,
            "details": {"contract_id": _h32("real-cid"), "kind": "contract-ruling", "outcome": "upheld", "ruling_sha256": _h32("rul")},
            "genesis": GENESIS, "lifecycle": "eternal", "network": "main", "notary": n_pin,
            "target_sha256": _h32("DIFFERENT-TARGET"), "tip_hash": _bh(749000), "tip_height": 749000, "type": "seallink-notary/1",
        },
        [ka_not["sk"]],
    )
    na_fact_mismatch = sl.sign_envelope(
        {
            "act_kind": "fact-attestation", "attested_at": ch["now"] - 60,
            "details": {"fact_schema": "seallink/f", "fact_sha256": _h32("real-fact"), "kind": "fact-attestation"},
            "genesis": GENESIS, "lifecycle": "eternal", "network": "main", "notary": n_pin,
            "target_sha256": _h32("DIFFERENT-TARGET"), "tip_hash": _bh(749000), "tip_height": 749000, "type": "seallink-notary/1",
        },
        [ka_not["sk"]],
    )
    na_child_mismatch = sl.sign_envelope(
        {
            "act_kind": "child-within-parent", "attested_at": ch["now"] - 60,
            "details": {"child_grant_id": _h32("real-cg"), "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": _h32("real-pg")},
            "genesis": GENESIS, "lifecycle": "eternal", "network": "main", "notary": n_pin,
            "target_sha256": _h32("DIFFERENT-TARGET"), "tip_hash": _bh(749000), "tip_height": 749000, "type": "seallink-notary/1",
        },
        [ka_not["sk"]],
    )
    tx_r, tx_f, tx_c = _h32("na-04-r"), _h32("na-04-f"), _h32("na-04-c")
    _add_tx(ch, tx_r, 749010, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(na_ruling_bad)).hex())
    _add_tx(ch, tx_f, 749010, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(na_fact_mismatch)).hex())
    _add_tx(ch, tx_c, 749010, {}, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(na_child_mismatch)).hex())
    assert v.verify_notary_act(na_ruling_bad, tx_r, _clean_ch(ch)).refusal_code == "WIRE_MEMBER"
    assert v.verify_notary_act(na_fact_mismatch, tx_f, _clean_ch(ch)).verdict == "ADMIT"
    assert v.verify_notary_act(na_child_mismatch, tx_c, _clean_ch(ch)).verdict == "ADMIT"
    print("[PASS] H-49 Part 3 (CLASS I ASYMMETRY): contract-ruling with mismatched target_sha256 REFUSES WIRE_MEMBER, while fact-attestation & child-within-parent ADMIT mismatched target_sha256!")
    print("ALL H-49 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()
