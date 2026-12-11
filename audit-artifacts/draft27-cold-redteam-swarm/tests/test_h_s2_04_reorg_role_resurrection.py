#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-04 (Badge I, tier-1).

Target:
  - spec/SPEC-03-identity-and-custody.md §1.2 (SL-IDEN-004, L44)
  - spec/SPEC-06-grants-and-delegation.md §4 Step 6c (L150) & Step 7c (L155)
  - tools/seallink_verifier.py Tier1Verifier._first_role_change_height (L4705-4750),
    Step 6c durable closure check (L20734-20738), Step 7c closure persistence (L20904-20919)

Demonstrates a real tier-1 security bypass (1-block reorg resurrection of a
confirmed-revoked compromised `link.grant` key) through public `admit_and_reserve`:
  1. On Fork A (tip=110), `id/alice` confirms `u_1` rotating `link.grant` from
     compromised `K1` to `K2` at `h_remove = 110`.
  2. Verifier inspects a `K1` grant (`recent_block = hash(109)`), refuses
     `NAME_ROLE_CHANGED`, and persists a durable closure with
     `retired_before_height = 110` (weaker than a mempool rotation at tip=110,
     which persists `111`).
  3. A 1-block reorg replaces block 110 with Fork B block `110'` omitting `u_1`
     (extending to tip=111).
  4. Attacker holding stolen `K1` submits a fresh grant with
     `recent_block = hash(110')` (`height = 110`), anchored at `111'`.
  5. Step 6c evaluates `root_recent_h (110) < retired_before_height (110)` -> False,
     and Step 7c walks Fork B where `K1` is still active -> FALSE ADMIT!
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from pathlib import Path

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

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW_TS = 1770000000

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


def _make_scenario():
    sk_own = sl.deterministic_privkey("h-s2-04-owner")
    pk_own = sl.compressed_pubkey(sk_own)
    pol_own = {"kind": "key", "pk": pk_own}
    spk_own = sl.compile_script_policy(pol_own)[0]

    sk_k1 = sl.deterministic_privkey("h-s2-04-grant-k1")
    x_k1 = sl.xonly_pubkey(sk_k1)
    sk_k2 = sl.deterministic_privkey("h-s2-04-grant-k2")
    x_k2 = sl.xonly_pubkey(sk_k2)

    sk_rcpt = sl.deterministic_privkey("h-s2-04-rcpt")
    x_rcpt = sl.xonly_pubkey(sk_rcpt)

    sk_exec = sl.deterministic_privkey("h-s2-04-exec")
    x_exec = sl.xonly_pubkey(sk_exec)

    sk_seal = sl.deterministic_privkey("h-s2-04-seal")
    pk_seal = sl.compressed_pubkey(sk_seal)
    pol_seal = {"kind": "key", "pk": pk_seal}
    spk_seal = sl.compile_script_policy(pol_seal)[0].hex()

    sk_fund = sl.deterministic_privkey("h-s2-04-fund")
    pk_fund = sl.compressed_pubkey(sk_fund)
    spk_fund = sl.compile_script_policy({"kind": "key", "pk": pk_fund})[0].hex()

    reg = {"txid": _h("h-s2-04-reg"), "vout": 0}
    blk_100 = _h("h-s2-04-blk-100")
    blk_105 = _h("h-s2-04-blk-105")
    blk_108 = _h("h-s2-04-blk-108")
    blk_109 = _h("h-s2-04-blk-109")
    blk_110_a = _h("h-s2-04-blk-110-fork-a")
    blk_110_b = _h("h-s2-04-blk-110-fork-b")
    blk_111_b = _h("h-s2-04-blk-111-fork-b")

    u0_val = sl.jcs_encode({"link": {"grant": x_k1}})
    u1_val = sl.jcs_encode({"link": {"grant": x_k2}})
    u0_scr = sl.encode_name_output("NAME_FIRSTUPDATE", spk_own, name=b"id/alice", rand=b"\x22" * 20, value=u0_val).hex()
    u1_scr = sl.encode_name_output("NAME_UPDATE", spk_own, name=b"id/alice", value=u1_val).hex()

    u0_rec = {
        "block_hash": blk_100,
        "block_time": NOW_TS - 1200,
        "confirmed_height": 100,
        "firstupdate_self_funded": True,
        "op": "NAME_FIRSTUPDATE",
        "output_script_hex": u0_scr,
        "owner_policy": pol_own,
        "txid": reg["txid"],
        "vout": 0,
    }
    tx_u1 = _h("h-s2-04-u1-rotate")
    u1_rec = {
        "block_hash": blk_110_a,
        "block_time": NOW_TS - 60,
        "confirmed_height": 110,
        "op": "NAME_UPDATE",
        "output_script_hex": u1_scr,
        "owner_policy": pol_own,
        "prev_input": {"sighash_bytes": [1], "txid": reg["txid"], "vout": 0, "witness_policy": pol_own},
        "txid": tx_u1,
        "vout": 0,
    }

    tx_fund = _h("h-s2-04-fund-tx")
    fund_rec = {
        "block_hash": blk_105,
        "block_time": NOW_TS - 600,
        "confirmed_height": 105,
        "outputs": {
            "0": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
            "1": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
            "2": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
            "3": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
            "4": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
            "5": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
        },
        "version": 2,
    }

    def _build_grant_and_inv(tag: str, recent_blk: str, recent_h: int, seal_h: int, seal_bh: str, anc_h: int, anc_bh: str, fund_vout_t: int, fund_vout_a: int):
        tx_seal = _h(f"h-s2-04-seal-{tag}")
        tx_anc = _h(f"h-s2-04-anc-{tag}")
        grant_payload = {
            "capabilities": [
                {
                    "action": "mail/read",
                    "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mail/read", "unit": "calls", "window": "term"}],
                    "target": "mailbox:id/alice:work",
                }
            ],
            "executor": {"key": x_exec, "name": "id/alice"},
            "genesis": GENESIS,
            "issuer": {
                "name": "id/alice",
                "owner_policy": pol_own,
                "registration": reg,
                "role_policy": {"m": 1, "pks": [x_k1]},
            },
            "network": "main",
            "not_after_height": 200,
            "not_before_height": recent_h,
            "recent_block": recent_blk,
            "recipient": {"key": x_rcpt, "mode": "key"},
            "revocation": {
                "construction": "W",
                "kind": "revocable",
                "mode": "seal",
                "seal": {"script_policy": pol_seal, "txid": tx_seal, "vout": 0},
            },
            "type": "seallink-grant/1",
        }
        grant_env = sl.sign_envelope(grant_payload, [sk_k1], [x_k1], 1)
        gid = sl.object_id(grant_payload)
        _assert_schema_valid("grant.schema.json", "", grant_env, f"grant-{tag}")

        inv_payload = {
            "action": "mail/read",
            "arguments": {"folder": "inbox", "message_id": f"msg-{tag}"},
            "executor": {"key": x_exec, "name": "id/alice"},
            "exp": NOW_TS + 600,
            "genesis": GENESIS,
            "iat": NOW_TS - 10,
            "network": "main",
            "nonce": _h(f"nonce-{tag}"),
            "proof_path": [{"grant_id": gid, "issuance_txid": tx_anc}],
            "target": "mailbox:id/alice:work",
            "type": "seallink-invocation/1",
        }
        inv_env = sl.sign_envelope(inv_payload, [sk_rcpt], [x_rcpt], 1)
        _assert_schema_valid("invocation.schema.json", "/$defs/Invocation", inv_env, f"inv-{tag}")

        tx_seal_rec = {
            "block_hash": seal_bh,
            "block_time": NOW_TS - 120,
            "confirmed_height": seal_h,
            "inputs": [{
                "prev_txid": tx_fund,
                "prev_vout": fund_vout_t,
                "script_sig_hex": "",
                "witness": [_der_sig_01(f"t-{tag}"), pk_fund],
            }],
            "outputs": {
                "0": {"script_pubkey_hex": spk_seal, "value_sat": 1000},
                "1": {"script_pubkey_hex": spk_fund, "value_sat": 1000},
            },
            "version": 2,
        }
        iss_prep = {
            "genesis": GENESIS,
            "grant_content_addr": sl.content_addr(grant_env),
            "grant_id": gid,
            "type": "seallink-issuance/1",
        }
        opret_01 = sl.encode_opreturn(0x01, sl.signing_digest(iss_prep).hex(), 0x00).hex()
        tx_anc_rec = {
            "block_hash": anc_bh,
            "block_time": NOW_TS - 60,
            "confirmed_height": anc_h,
            "inputs": [
                {"prev_txid": tx_seal, "prev_vout": 1, "script_sig_hex": "", "witness": [_der_sig_01(f"a1-{tag}"), pk_fund]},
                {"prev_txid": tx_fund, "prev_vout": fund_vout_a, "script_sig_hex": "", "witness": [_der_sig_01(f"a2-{tag}"), pk_fund]},
            ],
            "opreturns": [{"script_pubkey_hex": opret_01, "value_sat": 0, "vout": 0}],
            "outputs": {"0": {"script_pubkey_hex": opret_01, "value_sat": 0}},
            "version": 2,
        }
        return grant_env, inv_env, {tx_seal: tx_seal_rec, tx_anc: tx_anc_rec}

    g1, inv1, txs_1 = _build_grant_and_inv("g1-109", blk_109, 109, 108, blk_108, 109, blk_109, 0, 1)
    g2_evil, inv2_evil, txs_2 = _build_grant_and_inv("g2-110b", blk_110_b, 110, 110, blk_110_b, 111, blk_111_b, 2, 3)
    g3_ctrl, inv3_ctrl, txs_3 = _build_grant_and_inv("g3-109b", blk_109, 109, 110, blk_110_b, 111, blk_111_b, 4, 5)

    fork_a_raw = {
        "best_header_height": 110,
        "block_times": {"100": NOW_TS - 1200, "105": NOW_TS - 600, "108": NOW_TS - 300, "109": NOW_TS - 120, "110": NOW_TS - 60},
        "blocks": {blk_100: 100, blk_105: 105, blk_108: 108, blk_109: 109, blk_110_a: 110},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blk_110_a, "healthy": True, "height": 110, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {"id/alice": {"registration": reg, "updates": [u0_rec, u1_rec]}},
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blk_110_a, "height": 110},
            "start": {"hash": blk_110_a, "height": 110},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blk_110_a,
        "tip_header_time": NOW_TS - 60,
        "tip_height": 110,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {tx_fund: fund_rec, **txs_1},
    }

    fork_b_raw = copy.deepcopy(fork_a_raw)
    fork_b_raw["best_header_height"] = 111
    fork_b_raw["tip_height"] = 111
    fork_b_raw["tip_hash"] = blk_111_b
    fork_b_raw["blocks"] = {blk_100: 100, blk_105: 105, blk_108: 108, blk_109: 109, blk_110_b: 110, blk_111_b: 111}
    fork_b_raw["block_times"]["111"] = NOW_TS - 30
    fork_b_raw["tip_header_time"] = NOW_TS - 30
    fork_b_raw["tip_first_sight"] = NOW_TS - 30
    fork_b_raw["tip_median_time_past"] = NOW_TS - 30
    fork_b_raw["comparison_peers"] = [{"hash_at_tip": blk_111_b, "healthy": True, "height": 111, "id": "peer-a"}]
    fork_b_raw["observation_bracket"] = {
        "consistent": True,
        "end": {"hash": blk_111_b, "height": 111},
        "start": {"hash": blk_111_b, "height": 111},
    }
    fork_b_raw["names"]["id/alice"]["updates"] = [u0_rec]
    fork_b_raw["txs"] = {tx_fund: fund_rec, **txs_2, **txs_3}

    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", fork_a_raw, "fork_a")
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", fork_b_raw, "fork_b")

    exec_cfg = {
        "key": x_exec,
        "mailbox_bindings": {"mailbox:id/alice:work": {"name": "id/alice", "owner_policy": pol_own, "registration": reg}},
        "name": "id/alice",
        "pin": {"name": "id/alice", "owner_policy": pol_own, "registration": reg},
        "self_hosted": True,
        "service_type": "mail",
    }
    _assert_schema_valid("runner-contract.schema.json", "/$defs/ExecutorCfg", exec_cfg, "exec_cfg")
    return fork_a_raw, fork_b_raw, exec_cfg, (g1, inv1), (g2_evil, inv2_evil), (g3_ctrl, inv3_ctrl)


def test_regression_control() -> None:
    """Close correct variant: after observing K1->K2 at h=110 on Fork A and persisting durable closure,
    a reorged Fork B grant with recent_block=hash(109) (height 109 < 110) IS blocked at Step 6c."""
    fork_a, fork_b, exec_cfg, (g1, inv1), _, (g3_ctrl, inv3_ctrl) = _make_scenario()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    j = sv.FencedJournal(_h("h-s2-04-ctrl"), chain_scope=("main", GENESIS))

    r1 = v.admit_and_reserve(inv1, {"grants": [g1]}, sv.ChainView(fork_a), j, exec_cfg, actual_message_meta={"folder": "inbox"})
    assert r1.verdict == "REFUSE" and r1.refusal_code == "NAME_ROLE_CHANGED", f"Expected NAME_ROLE_CHANGED on Fork A, got {r1}"
    assert any(cl.get("cause") == "NAME_ROLE_CHANGED" for cl in j.closures.values()), "Expected persisted NAME_ROLE_CHANGED closure"

    r3 = v.admit_and_reserve(inv3_ctrl, {"grants": [g3_ctrl]}, sv.ChainView(fork_b), j, exec_cfg, actual_message_meta={"folder": "inbox"})
    assert r3.verdict == "REFUSE" and r3.refusal_code == "NAME_ROLE_CHANGED", (
        f"Expected durable closure to block recent_block=109 on Fork B, got {r3}"
    )


def test_demonstration_gap() -> None:
    """Demonstrates tier-1 Badge I bypass: 1-block reorg replacing block 110 with 110' lets stolen K1
    resurrect via recent_block=hash(110') (height 110 == retired_before_height) and FALSE-ADMIT."""
    fork_a, fork_b, exec_cfg, (g1, inv1), (g2_evil, inv2_evil), _ = _make_scenario()
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS)
    j = sv.FencedJournal(_h("h-s2-04-gap"), chain_scope=("main", GENESIS))

    r1 = v.admit_and_reserve(inv1, {"grants": [g1]}, sv.ChainView(fork_a), j, exec_cfg, actual_message_meta={"folder": "inbox"})
    assert r1.verdict == "REFUSE" and r1.refusal_code == "NAME_ROLE_CHANGED", f"Unexpected Fork A result: {r1}"
    rbh_vals = [cl["subject"].get("retired_before_height") for cl in j.closures.values() if cl.get("cause") == "NAME_ROLE_CHANGED"]

    r2 = v.admit_and_reserve(inv2_evil, {"grants": [g2_evil]}, sv.ChainView(fork_b), j, exec_cfg, actual_message_meta={"folder": "inbox"})
    assert r2.verdict != "ADMIT", (
        f"H-S2-04 Badge I CONFIRMED (tier-1 1-block reorg key resurrection): persisted retired_before_height={rbh_vals} "
        f"(off-by-one h_remove=110 instead of h_remove+1=111), so after 1-block reorg 110->110' a stolen K1 grant "
        f"with recent_block=hash(110') (height 110) bypassed Step 6c (110 < 110 == False) and FALSELY ADMITTED: {r2}!"
    )
    assert r2.refusal_code == "NAME_ROLE_CHANGED", f"Expected NAME_ROLE_CHANGED, got {r2}"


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
