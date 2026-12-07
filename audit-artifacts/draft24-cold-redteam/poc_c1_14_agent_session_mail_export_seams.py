#!/usr/bin/env python3
"""PoC C1-14 (F-15 HIGH & F-17 MEDIUM, Class I): agent/session Safety Failures,
mail/read Client Constraint Bypasses, & Migration Export Secret-Filter Gaps.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  F-15A (Emergency agent/session op="halt" bricked on ceiling == 0):
    A halt-only kill-switch grant for agent/session sets required quota
    (seallink/count, target, starts, term) max="0" (prohibiting new starts while
    permitting 0-cost emergency halt). Because seallink_verifier.py:16860 checks
    `if ceiling == 0 or used + reserve_amt > ceiling:` even when reserve_amt == 0,
    admit_and_reserve REFUSES emergency halt with QUOTA_EXCEEDED!
    Negative Control F-15A: Raising max="1" ADMITs halt while consuming 0 starts.
  F-15B (agent/session op="checkpoint" & op="halt" bypass mandatory contract.config_sha256):
    PROFILE-agent-v1 §6:104 mandates contract.config_sha256 for agent/session,
    yet seallink_verifier.py:17415 only enforces it when `op == "start"`.
    Both op="checkpoint" and op="halt" ADMIT against a contract omitting
    config_sha256!
    Negative Control F-15B: op="start" against the same contract cleanly refuses
    CONTRACT_CONFIG_MISMATCH.
  F-17A (mail/read ignores client arguments.max_bytes & arguments.sender_domain):
    PROFILE-mail-v1 §4.1:86 requires enforcing client-supplied max_bytes and
    sender_domain against actual_message_meta. Because _match_capability_where
    only inspects keys present in cap["where"], a grant with where={} ADMITs
    arguments={"max_bytes": "10", "sender_domain": "trusted.example"} even when
    actual_message_meta has size_bytes=999999 and sender_domain="phish.invalid"!
    Negative Control F-17A: Including max_bytes in cap["where"] refuses
    GRANT_CONSTRAINT_FAILED.
  F-17B (_is_forbidden_export_item:131 omits final segment & nested .env dir):
    seallink_verifier.py:131 checks `_FORBIDDEN_EXPORT_DIR_SEGMENTS` only on
    `segs[:-1]`, and checks `.env` only on `segs[-1]`. Thus:
      "mail/secrets/", "secrets", ".seallink", "keys", "mail/.env/creds.json"
    ALL bypass _is_forbidden_export_item (return False -> permitted in
    MigrationInventory)!
    Negative Control F-17B: "mail/secrets/key.txt" and "mail/.env" return True
    (blocked).
"""
import copy
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _der_sig() -> str:
    return "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def _ensure_fund(cd: dict, label: str, cpk: str) -> str:
    ftx = _h(f"fund-{label}")
    if ftx not in cd["txs"]:
        spk = sl.compile_script_policy({"kind": "key", "pk": cpk})[0].hex()
        cd["txs"][ftx] = {
            "block_hash": _h("blk-1"),
            "block_time": cd["block_times"]["1"],
            "confirmed_height": 1,
            "inputs": [],
            "outputs": {"0": {"script_pubkey_hex": spk, "value_sat": 100000}},
        }
    return ftx


def _iss_digest(grant_env: dict) -> str:
    gp = grant_env["payload"]
    prep = {
        "genesis": gp["genesis"],
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": sl.object_id(gp),
        "type": "seallink-issuance/1",
    }
    if "contract_id" in gp:
        prep["contract_id"] = gp["contract_id"]
    return sl.signing_digest(prep).hex()


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    tip_h = 100
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]

    cd: dict = {
        "best_header_height": tip_h,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": tip_time,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
        "genesis": GEN,
        "in_ibd": False,
        "names": {},
        "network": NET,
        "node_reachable": True,
        "now": tip_time,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_h},
            "start": {"hash": tip_hash, "height": tip_h},
        },
        "tip_first_sight": tip_time,
        "tip_hash": tip_hash,
        "tip_header_time": tip_time,
        "tip_height": tip_h,
        "txindex": True,
        "txs": {},
    }

    k_own = _mk_key("c1-14-own")
    k_grant = _mk_key("c1-14-grant")
    k_exec = _mk_key("c1-14-exec")
    k_rcpt = _mk_key("c1-14-rcpt")
    k_seal = _mk_key("c1-14-seal")
    k_cseal = _mk_key("c1-14-cseal")

    # Register id/principal
    reg_tx = _h("c1-14-reg")
    nv_str = sl.jcs_encode({"link": {"grant": k_grant["xpk"]}}).decode()
    fu_spk = _fu_script("id/principal", nv_str, k_own["pol"])
    cd["txs"][reg_tx] = {
        "block_hash": _h("blk-10"),
        "block_time": block_times["10"],
        "confirmed_height": 10,
        "inputs": [{"prev_txid": _ensure_fund(cd, "reg", k_own["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": fu_spk, "value_sat": 10000}},
    }
    cd["names"]["id/principal"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 10,
        "owner_policy": k_own["pol"],
        "registration": {"txid": reg_tx, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-10"),
                "confirmed_height": 10,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": fu_spk,
                "owner_authored": True,
                "owner_policy": k_own["pol"],
                "prev_owner_sighash_all": True,
                "txid": reg_tx,
                "value": nv_str,
                "vout": 0,
            }
        ],
        "value": nv_str,
    }
    iss_pin = {"name": "id/principal", "owner_policy": k_own["pol"], "registration": {"txid": reg_tx, "vout": 0}}
    tgt = "station:d/agent-host:slot1"
    cfg_sha = _h("agent-config")
    exec_cfg = {
        "actions": ["agent/session", "mail/read"],
        "key": k_exec["xpk"],
        "name": "d/agent-host",
        "runtime_config_sha256": cfg_sha,
        "station_slot_bindings": {tgt: iss_pin},
    }

    def add_seal_pair(lbl: str, cre_h: int) -> tuple[str, dict]:
        txid = _h(f"seal-{lbl}")
        cd["txs"][txid] = {
            "block_hash": _h(f"blk-{cre_h}"),
            "block_time": block_times[str(cre_h)],
            "confirmed_height": cre_h,
            "inputs": [{"prev_txid": _ensure_fund(cd, lbl, k_seal["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_seal["cpk"]]}],
            "outputs": {
                "0": {"script_pubkey_hex": k_seal["spk"], "value_sat": 5000},
                "1": {"script_pubkey_hex": k_seal["spk"], "value_sat": 5000},
            },
        }
        return txid, {"script_policy": k_seal["pol"], "txid": txid, "vout": 0}

    _, cseal_obj = add_seal_pair("cseal", 20)

    def make_session_setup(lbl: str, starts_max: str, include_contract_cfg: bool) -> tuple[dict, dict, str, dict, list[dict], dict]:
        c_obj: dict = {
            "clause_commitments": [sl.clause_commit(_h(f"csalt-{lbl}"), {"title": "Session"})],
            "contract_salt": _h(f"ctrsalt-{lbl}"),
            "genesis": GEN,
            "network": NET,
            "parties": [
                {"name_pin": iss_pin, "party_id": "p", "role": "client", "signing_policy": {"m": 1, "pks": [k_grant["xpk"]]}},
                {"party_id": "a", "role": "agent", "signing_policy": {"m": 1, "pks": [k_rcpt["xpk"]]}},
            ],
            "profile": "agent-v1",
            "seal": cseal_obj,
            "type": "seallink-contract/1",
            "window": {"not_before_height": 10},
        }
        if include_contract_cfg:
            c_obj["config_sha256"] = cfg_sha
        cid = sl.object_id(c_obj)
        assents = []
        a_anchors = {}
        for pid, prole, sk, pname in (("p", "client", k_grant["sk"], "id/principal"), ("a", "agent", k_rcpt["sk"], None)):
            ap = {
                "expires_at": tip_time + 3600,
                "genesis": GEN,
                "issued_at": block_times["50"] - 60,
                "network": NET,
                "nonce": _h(f"an-{lbl}-{pid}"),
                "party_id": pid,
                "party_role": prole,
                "target_id": cid,
                "target_type": "seallink-contract/1",
                "type": "seallink-assent/1",
            }
            if pname:
                ap["party_name"] = pname
            a_env = sl.sign_envelope(ap, [sk])
            assents.append(a_env)
            atx = _h(f"atx-{lbl}-{pid}")
            cd["txs"][atx] = {
                "block_hash": _h("blk-50"),
                "block_time": block_times["50"],
                "confirmed_height": 50,
                "inputs": [{"prev_txid": _ensure_fund(cd, f"a-{lbl}-{pid}", k_own["cpk"]), "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}],
                "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, sl.content_addr(a_env)).hex(), "value_sat": 0}},
            }
            a_anchors[pid] = atx

        g_stx, g_seal = add_seal_pair(f"g-{lbl}", 30)
        gp = {
            "capabilities": [
                {
                    "action": "agent/session",
                    "quotas": [{"kind": "seallink/count", "max": starts_max, "resource": tgt, "unit": "starts", "window": "term"}],
                    "target": tgt,
                    "where": {},
                }
            ],
            "contract_id": cid,
            "executor": {"key": k_exec["xpk"], "name": "d/agent-host"},
            "genesis": GEN,
            "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [k_grant["xpk"]]}},
            "network": NET,
            "not_after_height": 200,
            "not_before_height": 45,
            "recent_block": _h("blk-40"),
            "recipient": {"key": k_rcpt["xpk"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": g_seal},
            "type": "seallink-grant/1",
        }
        g_env = sl.sign_envelope(gp, [k_grant["sk"]])
        gid = sl.object_id(gp)
        g_itx = _h(f"gitx-{lbl}")
        cd["txs"][g_stx]["outputs"]["1"]["spent_by_txid"] = g_itx
        cd["txs"][g_itx] = {
            "block_hash": _h("blk-50"),
            "block_time": block_times["50"],
            "confirmed_height": 50,
            "inputs": [{"prev_txid": g_stx, "prev_vout": 1, "witness": [_der_sig(), k_seal["cpk"]]}],
            "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, _iss_digest(g_env)).hex(), "value_sat": 0}},
        }
        return g_env, c_obj, g_itx, a_anchors, assents, {"grant_id": gid, "issuance_txid": g_itx}

    def invoke_session(op: str, setup: tuple, j_lbl: str, cfg_arg: str = cfg_sha) -> sv.VerifierResult:
        g_env, c_obj, _, a_anchors, assents, pe = setup
        inv_env = sl.sign_envelope(
            {
                "action": "agent/session",
                "arguments": {"config_sha256": cfg_arg, "op": op, "session_slot": "slot1"},
                "executor": {"key": k_exec["xpk"], "name": "d/agent-host"},
                "exp": tip_time + 300,
                "genesis": GEN,
                "iat": tip_time - 10,
                "network": NET,
                "nonce": _h(f"inv-{j_lbl}-{op}"),
                "proof_path": [pe],
                "target": tgt,
                "type": "seallink-invocation/1",
            },
            [k_rcpt["sk"]],
        )
        return v.admit_and_reserve(
            inv_env,
            {"assent_anchors": a_anchors, "contract": c_obj, "contract_assents": assents, "grants": [g_env]},
            sv.ChainView(cd),
            sv.FencedJournal(_h(f"j-{j_lbl}-{op}"), write_token=1, chain_scope=(NET, GEN)),
            exec_cfg,
        )

    # --- F-15A: Emergency halt bricked on max="0" (ceiling == 0) ---
    s_max0 = make_session_setup("max0", starts_max="0", include_contract_cfg=True)
    res_15a = invoke_session("halt", s_max0, "f15a")
    assert res_15a.verdict == "REFUSE" and res_15a.refusal_code == "QUOTA_EXCEEDED", f"F-15A got {res_15a}"

    # Negative Control F-15A: max="1" ADMITs halt with reserve=0!
    s_max1 = make_session_setup("max1", starts_max="1", include_contract_cfg=True)
    res_15a_nc = invoke_session("halt", s_max1, "f15a-nc")
    assert res_15a_nc.verdict == "ADMIT", f"NC F-15A got {res_15a_nc}"
    assert res_15a_nc.details["reserved_ops"][0]["reserve"] == 0

    # --- F-15B: checkpoint & halt bypass mandatory contract.config_sha256 ---
    s_nocfg = make_session_setup("nocfg", starts_max="5", include_contract_cfg=False)
    res_15b_ckpt = invoke_session("checkpoint", s_nocfg, "f15b", cfg_arg=_h("arbitrary-unpinned-config"))
    res_15b_halt = invoke_session("halt", s_nocfg, "f15b", cfg_arg=_h("arbitrary-unpinned-config"))
    assert res_15b_ckpt.verdict == "ADMIT", f"F-15B checkpoint got {res_15b_ckpt}"
    assert res_15b_halt.verdict == "ADMIT", f"F-15B halt got {res_15b_halt}"
    # Negative Control F-15B: op="start" against same contract refuses CONTRACT_CONFIG_MISMATCH
    res_15b_nc = invoke_session("start", s_nocfg, "f15b-nc")
    assert res_15b_nc.verdict == "REFUSE" and res_15b_nc.refusal_code == "CONTRACT_CONFIG_MISMATCH", f"NC F-15B got {res_15b_nc}"

    # --- F-17A: mail/read ignores client arguments.max_bytes & sender_domain when where == {} ---
    cap_empty_where = {"action": "mail/read", "target": "mailbox:id/principal:primary", "where": {}}
    cap_with_mb = {"action": "mail/read", "target": "mailbox:id/principal:primary", "where": {"max_bytes": {"range": {"max": "1000000"}}}}
    args_mail = {"folder": "inbox", "max_bytes": "10", "message_id": "m1", "sender_domain": "trusted.example"}
    actual_meta = {"folder": "inbox", "sender_domain": "phish.invalid", "size_bytes": 999999}
    ok_17a = sv.Tier1Verifier._match_capability_where("mail/read", cap_empty_where, args_mail, actual_message_meta=actual_meta)
    assert ok_17a is True, "F-17A expected where={} to silently ignore client max_bytes & sender_domain"
    # Negative Control F-17A: when max_bytes IS in cap["where"], client max_bytes < size_bytes is rejected!
    ok_17a_nc = sv.Tier1Verifier._match_capability_where("mail/read", cap_with_mb, args_mail, actual_message_meta=actual_meta)
    assert ok_17a_nc is False, "NC F-17A expected False when max_bytes is in where"

    # --- F-17B: _is_forbidden_export_item secret-filter bypasses ---
    bypass_paths = [
        "mail/secrets/",
        "secrets",
        ".seallink",
        "keys",
        "mail/.env/creds.json",
    ]
    for bp in bypass_paths:
        assert sv._is_forbidden_export_item({"path": bp}) is False, f"F-17B expected bypass (False) for {bp!r}"
    # Negative Control F-17B: nested secret file & leaf .env ARE blocked (True)
    for blocked in ("mail/secrets/key.txt", "mail/.env", "mail/.seallink/journal.db"):
        assert sv._is_forbidden_export_item({"path": blocked}) is True, f"NC F-17B expected blocked (True) for {blocked!r}"

    print("[PASS] poc_c1_14_agent_session_mail_export_seams:")
    print(f"  F-15A (agent/session halt w/ max='0'):                 {res_15a.verdict} {res_15a.refusal_code} (NC max='1': {res_15a_nc.verdict}, reserve=0)")
    print(f"  F-15B (checkpoint/halt omit contract.config_sha256):   ckpt={res_15b_ckpt.verdict}, halt={res_15b_halt.verdict} (NC start: {res_15b_nc.refusal_code})")
    print(f"  F-17A (mail/read where={{}} ignores max_bytes/sender):  match={ok_17a} (NC w/ where.max_bytes: {ok_17a_nc})")
    print(f"  F-17B (_is_forbidden_export_item bypasses):            {len(bypass_paths)}/5 secret paths ALLOWED (NC 3/3 blocked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
