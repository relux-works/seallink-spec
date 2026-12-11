#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for R2-S2-01 (NEW Code-Level Bug — Badge I, tier-1).

Target:
  - tools/nc_rpc_adapter.py ColdNamecoinObserver.build_chain_view Step 4b:
      * Sub-bug A (L2659-2675): `reb_window_end_by_reg[reg_tkey_13] = uh_13_c + delay_blocks`
        skips EVERY subsequent `0x13` with `uh_13_c < win_end_prev` WITHOUT checking
        whether the earlier `0x13` was cancelled by `0x10` (SPEC-04 §6.1 L256)!
      * Sub-bug B (L2398-2431 & L2627): `_scan_origins_for_step4b` unconditionally sets
        `superseded_cutoffs_by_reg[B_1] = h_0c + d_rec` whenever a confirmed `0x0c` lacks
        a `0x10` cancel and `mat_h_0c <= tip_h` WITHOUT checking whether `0x0c`'s
        `target_reg` was valid vs `aborted_rec_invalid` (SPEC-04 §6 L228)!
  - Normative Rules Violated:
      * spec/SPEC-04-origin-and-guardianship.md §6 (L228: `aborted_rec_invalid` preserves `B_k` active)
      * spec/SPEC-04-origin-and-guardianship.md §6.1 (L253 D20-DEC-8 `{origin/1, active B_k}`
        minimal lifetime backup; L256 `0x10` immediately aborts `0x13` and restores `B_1` active)
      * CONFORMANCE.md §3 (L53: ColdNamecoinObserver cold discovery)

Demonstrates REAL tier-1 live-actor bricking end-to-end through
`ColdNamecoinObserver.build_chain_view(...) -> Tier1Verifier.verify_origin_and_status(...)`
on Draft 2020-12 schema-valid objects:
  - Scenario A (0x10-cancelled 0x13 blinds subsequent 0x13):
      Autonomous `id/alice` (`B_1`) proposes `0x13` #1 to `id/typo` at h=140 (delay=200 -> end=340),
      cancels it via `0x10` at h=145 (restoring `B_1` active), proposes valid `0x13` #2 to
      `id/alice2` (`B_2`) at h=150 (< 340, delay=144 -> matures h=294, Step-3 activates h=295),
      and later rebinds `B_2 -> id/alice3` (`B_3`, matures h=454, activates h=455).
      Under D20-DEC-8 (`{origin/1, active B_3}` minimal backup, omitting superseded `B_2`),
      `ColdNamecoinObserver` SKIPS `0x13` #2 (150 < 340) -> omits `id/alice2`, `b2_reg`, and
      `T_offer_2` -> `Tier1Verifier.verify_origin_and_status` PERMANENTLY BRICKS live
      `{origin/1, B_3}` with `ORIGIN_STATUS_INCOMPLETE`!
  - Scenario B (aborted_rec_invalid 0x0c falsely marks B_1 superseded):
      Autonomous `id/alice` (`B_1`, `dual_party_delayed`, delay=144) receives a confirmed `0x0c`
      at h=140 targeting an invalid/non-existent `target_reg` (aborts as `aborted_rec_invalid`
      at h=284, preserving `B_1` active!). At h=300 (>= 284), `B_1` validly executes `0x13`
      to `B_2` (matures h=444, activates h=445) -> `B_2` validly executes `0x13` to `B_3`.
      `ColdNamecoinObserver` marks `B_1` superseded at 284 -> SKIPS `0x13` at h=300 ->
      PERMANENTLY BRICKS live `{origin/1, B_3}` with `ORIGIN_STATUS_INCOMPLETE`!
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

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

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

NOW_TS = 1795220000

_RESOURCES = []
_ID_BY_NAME: dict[str, str] = {}
for _p in list((REPO_ROOT / "schemas").glob("*.json")) + list((REPO_ROOT / "conformance" / "schemas").glob("*.json")):
    _doc = json.loads(_p.read_text("utf-8"))
    _RESOURCES.append((_doc["$id"], Resource.from_contents(_doc)))
    _ID_BY_NAME[_p.name] = _doc["$id"]
_SCHEMA_REG = Registry().with_resources(_RESOURCES)


def _assert_schema_valid(schema_file: str, ptr: str, obj: object, label: str) -> None:
    ref = f"{_ID_BY_NAME[schema_file]}#{ptr}" if ptr else _ID_BY_NAME[schema_file]
    v = Draft202012Validator({"$ref": ref}, registry=_SCHEMA_REG)
    errs = list(v.iter_errors(obj))
    assert not errs, f"{label} failed Draft 2020-12 validation against {schema_file}#{ptr}: {errs[0].message}"


def _h(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _der_sig_01(seed: str) -> str:
    r_val = int.from_bytes(hashlib.sha256((seed + ":r").encode()).digest(), "big") | (1 << 254)
    s_val = int.from_bytes(hashlib.sha256((seed + ":s").encode()).digest(), "big") | (1 << 254)
    r_b = r_val.to_bytes((r_val.bit_length() + 7) // 8, "big")
    if r_b[0] & 0x80:
        r_b = b"\x00" + r_b
    s_b = s_val.to_bytes((s_val.bit_length() + 7) // 8, "big")
    if s_b[0] & 0x80:
        s_b = b"\x00" + s_b
    body = bytes([0x02, len(r_b)]) + r_b + bytes([0x02, len(s_b)]) + s_b
    return (bytes([0x30, len(body)]) + body + b"\x01").hex()


def _run_e2e_scenario(mode: str) -> tuple[dict | None, str | None, dict]:
    """Build a complete mock Namecoin RPC world, run ColdNamecoinObserver.build_chain_view on minimal
    D20-DEC-8 `{origin/1, active B_3}` bundle, validate ChainViewSnapshot schema, and verify via
    Tier1Verifier.verify_origin_and_status.

    Modes:
      - 'control': clean B_1 -> B_2 (at h=150) -> B_3 (at h=310) without cancelled 0x13 or aborted 0x0c.
      - 'cancelled_0x13': B_1 opens 0x13 #1 to id/typo at h=140 (delay=200), cancels via 0x10 at h=145,
        then validly rebinds B_1 -> B_2 at h=150 (< 340) -> B_3 at h=310.
      - 'aborted_0x0c': B_1 receives confirmed 0x0c to absent target_reg at h=140 (delay=144 -> aborts
        aborted_rec_invalid at h=284, preserving B_1 active), then validly rebinds B_1 -> B_2 at h=300
        (>= 284) -> B_3 at h=460.
    """
    tip_h = 650
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    bh = lambda h: genesis if h == 0 else _h(f"r2-s2-01-{mode}-blk-{h}")
    btime = lambda h: NOW_TS - (tip_h - h) * 10 - 60

    sk_ca = sl.deterministic_privkey(f"r2-{mode}-ca")
    pk_ca = sl.compressed_pubkey(sk_ca)
    pol_ca = {"kind": "key", "pk": pk_ca}
    spk_ca = sl.compile_script_policy(pol_ca)[0]

    sk_ca_cred = sl.deterministic_privkey(f"r2-{mode}-ca-cred")
    x_ca_cred = sl.xonly_pubkey(sk_ca_cred)

    sk_b1 = sl.deterministic_privkey(f"r2-{mode}-b1")
    pk_b1 = sl.compressed_pubkey(sk_b1)
    pol_b1 = {"kind": "key", "pk": pk_b1}
    spk_b1 = sl.compile_script_policy(pol_b1)[0]

    sk_typo = sl.deterministic_privkey(f"r2-{mode}-typo")
    pk_typo = sl.compressed_pubkey(sk_typo)
    pol_typo = {"kind": "key", "pk": pk_typo}
    spk_typo = sl.compile_script_policy(pol_typo)[0]

    sk_b2 = sl.deterministic_privkey(f"r2-{mode}-b2")
    pk_b2 = sl.compressed_pubkey(sk_b2)
    pol_b2 = {"kind": "key", "pk": pk_b2}
    spk_b2 = sl.compile_script_policy(pol_b2)[0]

    sk_b3 = sl.deterministic_privkey(f"r2-{mode}-b3")
    pk_b3 = sl.compressed_pubkey(sk_b3)
    pol_b3 = {"kind": "key", "pk": pk_b3}
    spk_b3 = sl.compile_script_policy(pol_b3)[0]

    sk_bs = sl.deterministic_privkey(f"r2-{mode}-bs")
    pk_bs = sl.compressed_pubkey(sk_bs)
    pol_bs = {"kind": "key", "pk": pk_bs}
    spk_bs = sl.compile_script_policy(pol_bs)[0]

    sk_ss = sl.deterministic_privkey(f"r2-{mode}-ss")
    pk_ss = sl.compressed_pubkey(sk_ss)
    pol_ss = {"kind": "key", "pk": pk_ss}
    spk_ss = sl.compile_script_policy(pol_ss)[0]

    sk_disp = sl.deterministic_privkey(f"r2-{mode}-disp")
    pk_disp = sl.compressed_pubkey(sk_disp)
    sk_arb = sl.deterministic_privkey(f"r2-{mode}-arb")
    pk_arb = sl.compressed_pubkey(sk_arb)
    pol_rs = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(pk_disp, pk_arb)}
    spk_rs, ws_rs = sl.compile_script_policy(pol_rs)
    assert ws_rs is not None

    sk_fund = sl.deterministic_privkey(f"r2-{mode}-fund")
    pk_fund = sl.compressed_pubkey(sk_fund)
    spk_fund = sl.compile_script_policy({"kind": "key", "pk": pk_fund})[0]
    x_init = sl.xonly_pubkey(sl.deterministic_privkey(f"r2-{mode}-init"))

    txs: dict[str, dict[str, Any]] = {}
    name_hist: dict[str, list[dict[str, Any]]] = {}
    spent_ops: set[tuple[str, int]] = set()
    blocks_txs: dict[int, list[dict[str, Any]]] = {}

    def _add_rpc_tx(txid: str, h: int, vins: list[dict], vouts: list[dict], version: int = 0x7100) -> None:
        t = {
            "blockhash": bh(h),
            "confirmations": tip_h - h + 1,
            "txid": txid,
            "version": version,
            "vin": vins,
            "vout": vouts,
        }
        txs[txid] = t
        blocks_txs.setdefault(h, []).append(t)
        for vi in vins:
            if "txid" in vi and "vout" in vi:
                spent_ops.add((vi["txid"], int(vi["vout"])))

    def _mk_name_new_and_fu(tag: str, nm_s: str, pk_h: str, spk_b: bytes, val_b: bytes, h_nn: int, h_fu: int) -> tuple[str, str]:
        rand_b = hashlib.sha256(f"rand-{mode}-{tag}".encode()).digest()[:20]
        tx_nn = _h(f"nn-{mode}-{tag}")
        tx_fu = _h(f"fu-{mode}-{tag}")
        _add_rpc_tx(
            tx_nn, h_nn,
            [{"txid": tx_fund, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01(f"nn-{tag}"), pk_fund]}],
            [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_NEW", spk_b, hash20=sl.hash160(rand_b + nm_s.encode())).hex()}}],
        )
        _add_rpc_tx(
            tx_fu, h_fu,
            [{"txid": tx_nn, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01(f"fu-{tag}"), pk_h]}],
            [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_b, name=nm_s.encode(), rand=rand_b, value=val_b).hex()}}],
        )
        name_hist.setdefault(nm_s, []).append({"height": h_fu, "txid": tx_fu, "vout": 0})
        return tx_nn, tx_fu

    # Funding tx at h=50
    tx_fund = _h(f"fund-{mode}")
    _add_rpc_tx(
        tx_fund, 50,
        [{"txid": _h(f"cb-{mode}"), "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("f0"), pk_fund]}],
        [{"n": n_i, "value_sat": 50000, "scriptPubKey": {"hex": spk_fund.hex()}} for n_i in range(8)],
        version=2,
    )

    # CA id/ca registered at h=80
    _, tx_ca_fu = _mk_name_new_and_fu("ca", "id/ca", pk_ca, spk_ca, sl.jcs_encode({"link": {"cred": x_ca_cred}}), 70, 80)
    reg_ca = {"txid": tx_ca_fu, "vout": 0}

    # Seals tx at h=90 (vout 0 = binding_seal, vout 1 = status_seal, vout 2 = recovery_seal)
    tx_seals = _h(f"seals-{mode}")
    _add_rpc_tx(
        tx_seals, 90,
        [{"txid": tx_fund, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("seals"), pk_fund]}],
        [
            {"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": spk_bs.hex()}},
            {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk_ss.hex()}},
            {"n": 2, "value_sat": 1000, "scriptPubKey": {"hex": spk_rs.hex()}},
        ],
        version=2,
    )

    # Origin/1 anchored at h=100
    orig_payload = {
        "binding_seal": {"script_policy": pol_bs, "txid": tx_seals, "vout": 0},
        "claims": {"intended_name": "id/alice", "intended_owner_policy": pol_b1},
        "genesis": genesis,
        "issuer": {"name": "id/ca", "owner_policy": pol_ca, "registration": reg_ca, "role_policy": {"m": 1, "pks": [x_ca_cred]}},
        "name_recovery": {
            "arbiter_pk": pk_arb,
            "delay_blocks": 144,
            "disposer_pk": pk_disp,
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": pol_rs, "txid": tx_seals, "vout": 2},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h(f"req-{mode}"),
        "status_seal": {"script_policy": pol_ss, "txid": tx_seals, "vout": 1},
        "subject_initial_key": x_init,
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_payload, [sk_ca_cred], [x_ca_cred], 1)
    _assert_schema_valid("origin.schema.json", "", orig_env, f"origin-{mode}")
    oid = sl.object_id(orig_payload)

    tx_orig = _h(f"orig-{mode}")
    _add_rpc_tx(
        tx_orig, 100,
        [{"txid": tx_fund, "vout": 2, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("orig"), pk_fund]}],
        [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env), 0x00).hex()}}],
        version=2,
    )

    # B_1 = id/alice at h=110, bound via 0x0c at h=115
    _, tx_b1_fu = _mk_name_new_and_fu("b1", "id/alice", pk_b1, spk_b1, sl.jcs_encode({"link": {"origin": oid}}), 105, 110)
    reg_b1 = {"txid": tx_b1_fu, "vout": 0}
    nb1 = {
        "binding_mode": "initial",
        "genesis": genesis,
        "name": "id/alice",
        "network": "main",
        "origin_id": oid,
        "owner_policy": pol_b1,
        "registration": reg_b1,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    _assert_schema_valid("guardian.schema.json", "/$defs/NameBinding", nb1, f"nb1-{mode}")
    bid1 = sl.object_id(nb1)

    tx_bind1 = _h(f"bind1-{mode}")
    _add_rpc_tx(
        tx_bind1, 115,
        [{"txid": tx_seals, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("bind1"), pk_bs]}],
        [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, bid1, 0x00, reg_txid_hex=tx_b1_fu, reg_vout=0).hex()}}],
        version=2,
    )

    b1_tip_tx = tx_b1_fu
    b1_tip_vout = 0

    if mode == "cancelled_0x13":
        # B_1 proposes 0x13 #1 to id/typo at h=140 (delay=200 -> window end = 340), then cancels via 0x10 at h=145!
        _, tx_typo_fu = _mk_name_new_and_fu("typo", "id/typo", pk_typo, spk_typo, b"", 120, 125)
        tx_typo_off = _h(f"typo-off-{mode}")
        _add_rpc_tx(
            tx_typo_off, 130,
            [{"txid": tx_typo_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("to1"), pk_typo]}],
            [
                {"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_typo, name=b"id/typo", value=b"").hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk_typo.hex()}},
            ],
        )
        name_hist["id/typo"].append({"height": 130, "txid": tx_typo_off, "vout": 0})

        nb_typo = {
            "binding_mode": "voluntary",
            "consent_outpoint": {"txid": tx_typo_off, "vout": 1},
            "delay_blocks": 200,
            "genesis": genesis,
            "name": "id/typo",
            "network": "main",
            "origin_id": oid,
            "owner_policy": pol_typo,
            "registration": {"txid": tx_typo_fu, "vout": 0},
            "seq": 2,
            "supersedes_binding_id": bid1,
            "type": "seallink-name-binding/1",
        }
        bid_typo = sl.object_id(nb_typo)
        tx_13_typo = _h(f"tx13-typo-{mode}")
        _add_rpc_tx(
            tx_13_typo, 140,
            [
                {"txid": b1_tip_tx, "vout": b1_tip_vout, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b1-13t"), pk_b1]},
                {"txid": tx_typo_off, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("t-c"), pk_typo]},
            ],
            [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, bid_typo, 0x00, b2_reg_txid_hex=tx_typo_fu, b2_reg_vout=0, delay_blocks=200).hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b1, name=b"id/alice", value=b"{}").hex()}},
            ],
        )
        name_hist["id/alice"].append({"height": 140, "txid": tx_13_typo, "vout": 1})
        b1_tip_tx, b1_tip_vout = tx_13_typo, 1

        # Owner cancels 0x13 #1 via 0x10 at h=145 -> B_1 restored active!
        tx_10_cancel = _h(f"tx10-cancel-{mode}")
        _add_rpc_tx(
            tx_10_cancel, 145,
            [{"txid": b1_tip_tx, "vout": b1_tip_vout, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b1-10"), pk_b1]}],
            [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x10, bid_typo, 0x00).hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b1, name=b"id/alice", value=b"{}").hex()}},
            ],
        )
        name_hist["id/alice"].append({"height": 145, "txid": tx_10_cancel, "vout": 1})
        b1_tip_tx, b1_tip_vout = tx_10_cancel, 1

    elif mode == "aborted_0x0c":
        # Confirmed 0x0c on recovery_seal at h=140 targeting an ABSENT target_reg -> aborts as aborted_rec_invalid at h=284!
        tx_0c_abort = _h(f"tx0c-abort-{mode}")
        bogus_target_tx = _h(f"absent-target-{mode}")
        # both_of_2 single-key pair compiles as OP_2 <a_pk> <b_pk> OP_2 OP_CHECKMULTISIG -> witness ["", sig1, sig2, ws]
        _add_rpc_tx(
            tx_0c_abort, 140,
            [{"txid": tx_seals, "vout": 2, "scriptSig": {"hex": ""}, "txinwitness": ["", _der_sig_01("rs-a"), _der_sig_01("rs-b"), ws_rs.hex()]}],
            [
                {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x0C, _h("aborted-cand"), 0x00, reg_txid_hex=bogus_target_tx, reg_vout=0).hex()}},
                {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk_rs.hex()}},
            ],
            version=2,
        )

    # Legitimate B_1 -> B_2 (id/alice2) voluntary rebind:
    # h_13_b2 = 150 (control & cancelled_0x13, strictly < 340!) or 300 (aborted_0x0c, >= 284!)
    h_13_b2 = 300 if mode == "aborted_0x0c" else 150
    h_b2_act = h_13_b2 + 144 + 1  # matures at h_13_b2+144, Step-3 activates 1 block later

    _, tx_b2_fu = _mk_name_new_and_fu("b2", "id/alice2", pk_b2, spk_b2, b"", 120, 125)
    reg_b2 = {"txid": tx_b2_fu, "vout": 0}
    tx_b2_off = _h(f"b2-off-{mode}")
    _add_rpc_tx(
        tx_b2_off, h_13_b2 - 5,
        [{"txid": tx_b2_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b2-off"), pk_b2]}],
        [
            {"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b2, name=b"id/alice2", value=b"").hex()}},
            {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk_b2.hex()}},
        ],
    )
    name_hist["id/alice2"].append({"height": h_13_b2 - 5, "txid": tx_b2_off, "vout": 0})

    nb2 = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": tx_b2_off, "vout": 1},
        "delay_blocks": 144,
        "genesis": genesis,
        "name": "id/alice2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": pol_b2,
        "registration": reg_b2,
        "seq": 2,
        "supersedes_binding_id": bid1,
        "type": "seallink-name-binding/1",
    }
    _assert_schema_valid("guardian.schema.json", "/$defs/NameBinding", nb2, f"nb2-{mode}")
    bid2 = sl.object_id(nb2)

    tx_13_b2 = _h(f"tx13-b2-{mode}")
    _add_rpc_tx(
        tx_13_b2, h_13_b2,
        [
            {"txid": b1_tip_tx, "vout": b1_tip_vout, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b1-13b2"), pk_b1]},
            {"txid": tx_b2_off, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b2-c"), pk_b2]},
        ],
        [
            {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, bid2, 0x00, b2_reg_txid_hex=tx_b2_fu, b2_reg_vout=0, delay_blocks=144).hex()}},
            {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b1, name=b"id/alice", value=b"{}").hex()}},
        ],
    )
    name_hist["id/alice"].append({"height": h_13_b2, "txid": tx_13_b2, "vout": 1})

    # Step-3 activation of B_2 at h_b2_act
    tx_b2_act = _h(f"b2-act-{mode}")
    _add_rpc_tx(
        tx_b2_act, h_b2_act,
        [{"txid": tx_b2_off, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b2-act"), pk_b2]}],
        [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b2, name=b"id/alice2", value=sl.jcs_encode({"link": {"origin": oid}})).hex()}}],
    )
    name_hist["id/alice2"].append({"height": h_b2_act, "txid": tx_b2_act, "vout": 0})

    # Legitimate B_2 -> B_3 (id/alice3) voluntary rebind (so under D20-DEC-8 minimal backup, ONLY {origin/1, B_3} is presented!)
    h_13_b3 = h_b2_act + 10
    h_b3_act = h_13_b3 + 144 + 1
    _, tx_b3_fu = _mk_name_new_and_fu("b3", "id/alice3", pk_b3, spk_b3, b"", h_b2_act - 10, h_b2_act - 5)
    reg_b3 = {"txid": tx_b3_fu, "vout": 0}
    tx_b3_off = _h(f"b3-off-{mode}")
    _add_rpc_tx(
        tx_b3_off, h_13_b3 - 5,
        [{"txid": tx_b3_fu, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b3-off"), pk_b3]}],
        [
            {"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b3, name=b"id/alice3", value=b"").hex()}},
            {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": spk_b3.hex()}},
        ],
    )
    name_hist["id/alice3"].append({"height": h_13_b3 - 5, "txid": tx_b3_off, "vout": 0})

    nb3 = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": tx_b3_off, "vout": 1},
        "delay_blocks": 144,
        "genesis": genesis,
        "name": "id/alice3",
        "network": "main",
        "origin_id": oid,
        "owner_policy": pol_b3,
        "registration": reg_b3,
        "seq": 3,
        "supersedes_binding_id": bid2,
        "type": "seallink-name-binding/1",
    }
    _assert_schema_valid("guardian.schema.json", "/$defs/NameBinding", nb3, f"nb3-{mode}")
    bid3 = sl.object_id(nb3)

    tx_13_b3 = _h(f"tx13-b3-{mode}")
    _add_rpc_tx(
        tx_13_b3, h_13_b3,
        [
            {"txid": tx_b2_act, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b2-13b3"), pk_b2]},
            {"txid": tx_b3_off, "vout": 1, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b3-c"), pk_b3]},
        ],
        [
            {"n": 0, "value_sat": 0, "scriptPubKey": {"hex": sl.encode_opreturn(0x13, bid3, 0x00, b2_reg_txid_hex=tx_b3_fu, b2_reg_vout=0, delay_blocks=144).hex()}},
            {"n": 1, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b2, name=b"id/alice2", value=b"{}").hex()}},
        ],
    )
    name_hist["id/alice2"].append({"height": h_13_b3, "txid": tx_13_b3, "vout": 1})

    tx_b3_act = _h(f"b3-act-{mode}")
    _add_rpc_tx(
        tx_b3_act, h_b3_act,
        [{"txid": tx_b3_off, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [_der_sig_01("b3-act"), pk_b3]}],
        [{"n": 0, "value_sat": 1000, "scriptPubKey": {"hex": sl.encode_name_output("NAME_UPDATE", spk_b3, name=b"id/alice3", value=sl.jcs_encode({"link": {"origin": oid}})).hex()}}],
    )
    name_hist["id/alice3"].append({"height": h_b3_act, "txid": tx_b3_act, "vout": 0})

    # Minimal D20-DEC-8 lifetime backup bundle: ONLY {origin/1, active B_3} (superseded B_1 and B_2 JSONs omitted!)
    origin_bundle = {
        "name_binding_txid": tx_bind1,
        "origin": orig_env,
        "origin_anchor_txid": tx_orig,
        "voluntary_rebind_bindings": [nb3],
    }

    hash_to_h = {bh(h): h for h in range(tip_h + 1)}

    def mock_rpc(method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {
                "bestblockhash": bh(tip_h),
                "blocks": tip_h,
                "chain": "main",
                "headers": tip_h,
                "initialblockdownload": False,
                "mediantime": btime(tip_h),
                "time": btime(tip_h),
            }
        if method == "getindexinfo":
            return {"txindex": {"best_block_height": tip_h, "synced": True}}
        if method == "getblockhash":
            h_q = int(args[0])
            if 0 <= h_q <= tip_h:
                return bh(h_q)
            raise RuntimeError("Block height out of range (-8)")
        if method == "getblockheader":
            h_q = hash_to_h.get(args[0])
            if h_q is None:
                raise RuntimeError("Block not found (-5)")
            return {
                "confirmations": tip_h - h_q + 1,
                "hash": args[0],
                "height": h_q,
                "mediantime": btime(h_q),
                "time": btime(h_q),
            }
        if method == "getblock":
            h_q = hash_to_h.get(args[0])
            if h_q is None:
                raise RuntimeError("Block not found (-5)")
            return {"hash": args[0], "height": h_q, "tx": list(blocks_txs.get(h_q, []))}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            tid = args[0]
            if tid in txs:
                return txs[tid]
            raise RuntimeError("No such mempool or blockchain transaction. (-5)")
        if method == "gettxout":
            tid, vout_n = args[0], int(args[1])
            if (tid, vout_n) in spent_ops:
                return None
            tx_o = txs.get(tid)
            if tx_o is None:
                return None
            vo = next((o for o in tx_o["vout"] if int(o["n"]) == vout_n), None)
            if vo is None or vo["scriptPubKey"]["hex"].startswith("6a"):
                return None
            return {"confirmations": tx_o["confirmations"], "scriptPubKey": vo["scriptPubKey"], "value": vo["value_sat"] / 1e8}
        if method == "gettxspendingprevout":
            return []
        if method == "name_history":
            nm_q = args[0]
            if nm_q in name_hist:
                return list(name_hist[nm_q])
            raise RuntimeError("name not found")
        raise RuntimeError(f"Unsupported mock RPC: {method} {args}")

    obs = nca.ColdNamecoinObserver(
        mock_rpc,
        [("peer-a", mock_rpc)],
        network="main",
        clock_mode="operational",
        clock_now_fn=lambda: NOW_TS,
        credible_utc_interval_fn=lambda: (NOW_TS - 5, NOW_TS + 5),
    )
    cv_dict = obs.build_chain_view(wire_objects=[origin_bundle], max_spender_scan_blocks=tip_h + 1)
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", cv_dict, f"cold-cv-{mode}")

    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=genesis,
        trusted_origin_issuer_pins=[{"name": "id/ca", "registration": reg_ca}],
    )
    st, err = v.verify_origin_and_status(origin_bundle, sv.ChainView(cv_dict))
    return st, err, cv_dict


def test_regression_control() -> None:
    """Close correct variant: clean B_1 -> B_2 -> B_3 chain under D20-DEC-8 `{origin/1, active B_3}` minimal
    backup (omitting superseded B_2) is discovered cleanly by ColdNamecoinObserver and ADMITS via Tier1Verifier."""
    st, err, cv = _run_e2e_scenario("control")
    assert err is None and st is not None, f"Expected clean D20-DEC-8 B_1->B_2->B_3 ADMIT, got err={err}, names={list(cv['names'])}"
    assert st["effective_binding"]["name"] == "id/alice3", f"Expected active binding id/alice3, got {st['effective_binding']}"


def test_demonstration_gap() -> None:
    """Demonstrates tier-1 Badge I live-actor bricking in ColdNamecoinObserver Step 4b (Sub-bugs A and B)."""
    # Sub-bug A: Cancelled 0x13 #1 (h=140, delay=200 -> 340, cancelled by 0x10 at h=145) blinds valid 0x13 #2 at h=150!
    st_a, err_a, cv_a = _run_e2e_scenario("cancelled_0x13")
    # Sub-bug B: aborted_rec_invalid 0x0c (h=140, delay=144 -> aborts at h=284) falsely marks B_1 superseded & blinds 0x13 at h=300!
    st_b, err_b, cv_b = _run_e2e_scenario("aborted_0x0c")

    assert err_a is None and st_a is not None, (
        f"R2-S2-01 Badge I CONFIRMED (tier-1 live-actor bricking in ColdNamecoinObserver Step 4b): "
        f"Sub-bug A (0x10-cancelled 0x13 blinding subsequent valid 0x13 within cancelled delay window) "
        f"dropped 'id/alice2' (discovered names={sorted(cv_a['names'])}) and bricked live {{origin/1, B_3}} "
        f"with err_a={err_a!r}; Sub-bug B (aborted_rec_invalid 0x0c falsely setting superseded_cutoffs_by_reg[B_1]=284) "
        f"dropped 'id/alice2' (discovered names={sorted(cv_b['names'])}) and bricked live {{origin/1, B_3}} "
        f"with err_b={err_b!r}!"
    )
    assert err_b is None and st_b is not None, (
        f"R2-S2-01 Sub-bug B CONFIRMED: aborted_rec_invalid 0x0c bricked live {{origin/1, B_3}} with err_b={err_b!r} "
        f"(discovered names={sorted(cv_b['names'])})!"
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
