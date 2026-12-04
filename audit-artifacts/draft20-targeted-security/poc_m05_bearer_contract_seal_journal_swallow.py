"""PoC S3-4 [MEDIUM]: verify_bearer_session Swallows JOURNAL_FENCED / JOURNAL_LOST Into SESSION_INVALID on Contract/Framework Seal Spend.

Demonstrates with strict Draft 2020-12 JSON Schema validation (enforce_schemas=True, require_jsonschema=True)
against unmodified commit e28f381:
  - `_validate_session_contract_env` (`seallink_verifier.py:15927`) discards the error returned by
    `self.evaluate_seal(rc["seal"], chain, required_depth=1, journal=journal, subject_id=expected_cid, subject_kind="contract")`,
    returning `None` even when `evaluate_seal` fails with `JOURNAL_FENCED` or `JOURNAL_LOST`!
  - `_validate_session_backing_grant` (`16077-16085`) then returns `hard_err=None`, causing `verify_bearer_session`
    (`16438`) to return `REFUSE(SESSION_INVALID)` instead of propagating `JOURNAL_FENCED`/`JOURNAL_LOST` as mandated by
    SPEC-06 §5 (unlike sibling `evaluate_seal` calls on `grant.revocation.seal` [16095], `parent.revocation.seal` [16132],
    `opener_auth_seal` / `member_entry_seal` [16408], which all propagate `JOURNAL_*` verbatim).

Simulates realistic mid-call CAS fencing (a standby replica acquires `active_write_token = 2` on the external CAS witness
between `check_continuity()` and the seal-spend closure append).
  - POSITIVE EXPLOIT 1 (contract.seal spent + concurrent CAS fence): `verify_bearer_session` returns `SESSION_INVALID` (swallows `JOURNAL_FENCED`!).
  - POSITIVE EXPLOIT 2 (framework_contract.seal spent + concurrent CAS fence): `verify_bearer_session` returns `SESSION_INVALID` (swallows `JOURNAL_FENCED`!).
  - NEGATIVE CONTROL (grant.revocation.seal spent + identical concurrent CAS fence): `verify_bearer_session` propagates `JOURNAL_FENCED` verbatim!
"""
from __future__ import annotations

import sys
from pathlib import Path
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import copy
from _harness_s3 import (
    CHAIN_SCOPE,
    GENESIS,
    FencedJournal,
    add_name,
    add_tx,
    clean_ch,
    h32,
    kp,
    make_chain,
    make_grant_with_anchor,
    make_verifier,
    sl,
    w_input,
)


class _ConcurrentFenceWitness(dict):
    """External CAS witness that simulates another replica taking over active_write_token on the 2nd check (inside append())."""

    def __init__(self, *args, flip_on_read_n: int = 2, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._reads = 0
        self._flip_on_read_n = flip_on_read_n

    def get(self, key, default=None):
        if key == "active_write_token":
            self._reads += 1
            if self._reads >= self._flip_on_read_n:
                super().__setitem__("active_write_token", 99)
                return 99
        return super().get(key, default)


def _build_contract_session_fixture():
    ch = make_chain(tip_h=750000, now=1770000000)
    k_iss_o, k_iss_g = kp("p4-iss-o"), kp("p4-iss-g")
    k_exec, k_rcpt = kp("p4-exec"), kp("p4-rcpt")
    k_fw_seal, k_c_seal, k_g_seal = kp("p4-fw-seal"), kp("p4-c-seal"), kp("p4-g-seal")
    iss_reg = {"txid": h32("p4-iss-reg"), "vout": 0}
    exec_reg = {"txid": h32("p4-exec-reg"), "vout": 0}
    add_name(ch, "id/p4-iss", iss_reg, k_iss_o["owner_pol"], {"link": {"grant": k_iss_g["xonly"]}}, first_h=748000, upd_h=748100)
    add_name(ch, "id/p4-exec", exec_reg, k_exec["owner_pol"], {}, first_h=748000, upd_h=748100)

    fw_seal_tx = h32("p4-fw-seal-tx")
    c_seal_tx = h32("p4-c-seal-tx")
    add_tx(ch, fw_seal_tx, 749000, {"0": {"script_pubkey_hex": k_fw_seal["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, c_seal_tx, 749010, {"0": {"script_pubkey_hex": k_c_seal["p2wpkh_spk"], "value_sat": 1000}})

    cfg_sha = h32("p4-runtime-cfg")
    target = "station:id/p4-exec:slot1"
    quotas = [{"kind": "seallink/count", "max": "5", "resource": target, "unit": "starts", "window": "term"}]
    parties = [
        {
            "name_pin": {"name": "id/p4-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg},
            "party_id": "issuer",
            "role": "client",
            "signing_policy": k_iss_g["role_pol"],
        },
        {
            "party_id": "agent",
            "role": "operator",
            "signing_policy": k_rcpt["role_pol"],
        },
    ]

    fw_clause_salt = h32("p4-fw-csalt")
    fw_clause = {"text": "Framework governance"}
    fw_contract = {
        "clause_commitments": [sl.clause_commit(fw_clause_salt, fw_clause)],
        "config_sha256": cfg_sha,
        "contract_salt": h32("p4-fw-salt"),
        "genesis": GENESIS,
        "network": "main",
        "parties": parties,
        "profile": "seallink/agent-session-v1",
        "seal": {"script_policy": k_fw_seal["owner_pol"], "txid": fw_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 760000, "not_before_height": 749000},
    }
    fw_id = sl.object_id(fw_contract)

    c_clause_salt = h32("p4-c-csalt")
    c_clause = {"text": "Session terms"}
    c_contract = {
        "clause_commitments": [sl.clause_commit(c_clause_salt, c_clause)],
        "config_sha256": cfg_sha,
        "contract_salt": h32("p4-c-salt"),
        "framework_id": fw_id,
        "genesis": GENESIS,
        "network": "main",
        "parties": parties,
        "profile": "seallink/agent-session-v1",
        "seal": {"script_policy": k_c_seal["owner_pol"], "txid": c_seal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": 756000, "not_before_height": 749100},
    }
    c_id = sl.object_id(c_contract)

    def _assent(cid: str, pid: str, role: str, sk_k: dict, nonce_lbl: str, iat_t: int, pname: str | None = None):
        ap = {
            "expires_at": iat_t + 100000,
            "genesis": GENESIS,
            "issued_at": iat_t,
            "network": "main",
            "nonce": h32(nonce_lbl),
            "party_id": pid,
            "party_role": role,
            "target_id": cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        if pname is not None:
            ap["party_name"] = pname
        return sl.sign_envelope(ap, [sk_k["sk"]])

    fw_assents = [
        _assent(fw_id, "issuer", "client", k_iss_g, "p4-fa1", ch["now"] - 60, "id/p4-iss"),
        _assent(fw_id, "agent", "operator", k_rcpt, "p4-fa2", ch["now"] - 60),
    ]
    c_iat = ch["block_times"]["749905"]
    c_assents = [
        _assent(c_id, "issuer", "client", k_iss_g, "p4-ca1", c_iat, "id/p4-iss"),
        _assent(c_id, "agent", "operator", k_rcpt, "p4-ca2", c_iat),
    ]
    # Anchor contract assents via 0x01 at height 749905 (<= grant 0x01 anchor height 749910)
    c_assent_anchors = {}
    for idx_a, aenv in enumerate(c_assents):
        atx = h32(f"p4-ca-anc-{idx_a}")
        add_tx(ch, atx, 749905, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(aenv)).hex())
        c_assent_anchors[aenv["payload"]["party_id"]] = {"txid": atx}

    iss_pin = {
        "name": "id/p4-iss",
        "owner_policy": k_iss_o["owner_pol"],
        "registration": iss_reg,
        "role_policy": k_iss_g["role_pol"],
    }
    exec_cfg = {
        "key": k_exec["xonly"],
        "name": "id/p4-exec",
        "pin": {"name": "id/p4-exec", "owner_policy": k_exec["owner_pol"], "registration": exec_reg},
        "runtime_config_sha256": cfg_sha,
        "station_slot_bindings": {
            target: [{"name": "id/p4-iss", "owner_policy": k_iss_o["owner_pol"], "registration": iss_reg}]
        },
    }
    genv, itx, g_seal = make_grant_with_anchor(
        ch,
        prefix="p4-g",
        issuer_pin=iss_pin,
        issuer_grant_k=k_iss_g,
        recipient={"key": k_rcpt["xonly"], "mode": "key"},
        executor={"key": k_exec["xonly"], "name": "id/p4-exec"},
        capabilities=[{"action": "agent/session", "quotas": quotas, "target": target}],
        contract_id=c_id,
        seal_k=k_g_seal,
    )
    gid = sl.object_id(genv["payload"])

    v = make_verifier()
    ew_open: dict = {}
    j_open = FencedJournal(h32("j-p4"), external_witness=ew_open, write_token=1, chain_scope=CHAIN_SCOPE)
    so_env = sl.sign_envelope(
        {
            "executor": {"key": k_exec["xonly"], "name": "id/p4-exec"},
            "exp": ch["now"] + 1800,
            "genesis": GENESIS,
            "iat": ch["now"] - 10,
            "network": "main",
            "nonce": h32("p4-so-n"),
            "op": "open",
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
            "quotas": quotas,
            "slot_binding": "slot-p4",
            "type": "seallink-session-open/1",
        },
        [k_rcpt["sk"]],
    )
    res_open = v.verify_session_open(
        so_env,
        {
            "assent_anchors": c_assent_anchors,
            "contract": c_contract,
            "contract_assents": c_assents,
            "framework_assents": fw_assents,
            "framework_contract": fw_contract,
            "grants": [genv],
        },
        clean_ch(ch),
        j_open,
        exec_cfg,
    )
    assert res_open.verdict == "ADMIT", res_open
    tok = res_open.details["bearer_token"]

    args = {"config_sha256": cfg_sha, "op": "start", "session_slot": "slot1"}
    return {
        "args": args,
        "c_contract": c_contract,
        "c_seal_tx": c_seal_tx,
        "ch": ch,
        "exec_cfg": exec_cfg,
        "fw_contract": fw_contract,
        "fw_seal_tx": fw_seal_tx,
        "g_seal_tx": g_seal["txid"],
        "genv": genv,
        "j_open": j_open,
        "k_c_seal": k_c_seal,
        "k_fw_seal": k_fw_seal,
        "k_g_seal": k_g_seal,
        "target": target,
        "tok": tok,
        "v": v,
    }


def _clone_journal_with_concurrent_fence(j_open: FencedJournal, *, flip_on_read_n: int) -> FencedJournal:
    ew_f = _ConcurrentFenceWitness(
        {
            "active_write_token": 1,
            "commitment": j_open.commitment,
            "genesis": GENESIS,
            "journal_id": j_open.journal_id,
            "network": "main",
            "pos": j_open.pos,
        },
        flip_on_read_n=flip_on_read_n,
    )
    j = FencedJournal.replay_persisted_entries(
        j_open.journal_id,
        copy.deepcopy(j_open.entries),
        chain_scope=CHAIN_SCOPE,
        external_witness=ew_f,
        write_token=1,
    )
    # Reset counter after replay_persisted_entries's 1 initial check so verify_bearer_session's check_continuity sees read #1!
    ew_f._reads = 0
    return j


def main() -> None:
    fx = _build_contract_session_fixture()
    v = fx["v"]

    # Sanity: unspent seals + unfenced journal -> ADMIT
    j_ok = FencedJournal.replay_persisted_entries(
        fx["j_open"].journal_id,
        copy.deepcopy(fx["j_open"].entries),
        chain_scope=CHAIN_SCOPE,
        external_witness={
            "active_write_token": 1,
            "commitment": fx["j_open"].commitment,
            "genesis": GENESIS,
            "journal_id": fx["j_open"].journal_id,
            "network": "main",
            "pos": fx["j_open"].pos,
        },
        write_token=1,
    )
    r_ok = v.verify_bearer_session(
        fx["tok"], "slot-p4", clean_ch(fx["ch"]), j_ok,
        grant_env=fx["genv"], contract_env=fx["c_contract"], framework_contract_env=fx["fw_contract"],
        action="agent/session", target=fx["target"], arguments=fx["args"], executor_cfg=fx["exec_cfg"],
    )
    assert r_ok.verdict == "ADMIT", r_ok

    # POSITIVE EXPLOIT 1: mid-call CAS fence observed during evaluate_seal(contract.seal) (read #2; fails even on spent OR unspent seal!) -> SWALLOWED into SESSION_INVALID!
    ch_c_spent = copy.deepcopy(fx["ch"])
    sp_c = h32("p4-c-spend")
    add_tx(ch_c_spent, sp_c, 749995, {}, inputs=[w_input(ch_c_spent, fx["c_seal_tx"], 0, key_info=fx["k_c_seal"])])
    ch_c_spent["txs"][fx["c_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = sp_c
    j_c = _clone_journal_with_concurrent_fence(fx["j_open"], flip_on_read_n=2)
    r_c_pos = v.verify_bearer_session(
        fx["tok"], "slot-p4", clean_ch(ch_c_spent), j_c,
        grant_env=fx["genv"], contract_env=fx["c_contract"], framework_contract_env=fx["fw_contract"],
        action="agent/session", target=fx["target"], arguments=fx["args"], executor_cfg=fx["exec_cfg"],
    )
    assert j_c.write_token_active is False, "journal MUST have fenced inside evaluate_seal(contract.seal)!"
    assert r_c_pos.verdict == "REFUSE" and r_c_pos.refusal_code == "SESSION_INVALID", r_c_pos

    # POSITIVE EXPLOIT 2: mid-call CAS fence observed during evaluate_seal(framework_contract.seal) (read #3) -> SWALLOWED into SESSION_INVALID!
    ch_fw_spent = copy.deepcopy(fx["ch"])
    sp_fw = h32("p4-fw-spend")
    add_tx(ch_fw_spent, sp_fw, 749995, {}, inputs=[w_input(ch_fw_spent, fx["fw_seal_tx"], 0, key_info=fx["k_fw_seal"])])
    ch_fw_spent["txs"][fx["fw_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = sp_fw
    j_fw = _clone_journal_with_concurrent_fence(fx["j_open"], flip_on_read_n=3)
    r_fw_pos = v.verify_bearer_session(
        fx["tok"], "slot-p4", clean_ch(ch_fw_spent), j_fw,
        grant_env=fx["genv"], contract_env=fx["c_contract"], framework_contract_env=fx["fw_contract"],
        action="agent/session", target=fx["target"], arguments=fx["args"], executor_cfg=fx["exec_cfg"],
    )
    assert j_fw.write_token_active is False, "journal MUST have fenced inside evaluate_seal(framework_contract.seal)!"
    assert r_fw_pos.verdict == "REFUSE" and r_fw_pos.refusal_code == "SESSION_INVALID", r_fw_pos

    # NEGATIVE CONTROL: IDENTICAL mid-call CAS fence observed during evaluate_seal(grant.revocation.seal) (read #4) -> propagates JOURNAL_FENCED verbatim!
    ch_g_spent = copy.deepcopy(fx["ch"])
    sp_g = h32("p4-g-spend")
    add_tx(ch_g_spent, sp_g, 749995, {}, inputs=[w_input(ch_g_spent, fx["g_seal_tx"], 0, key_info=fx["k_g_seal"])])
    ch_g_spent["txs"][fx["g_seal_tx"]]["outputs"]["0"]["spent_by_txid"] = sp_g
    j_g = _clone_journal_with_concurrent_fence(fx["j_open"], flip_on_read_n=4)
    r_g_neg = v.verify_bearer_session(
        fx["tok"], "slot-p4", clean_ch(ch_g_spent), j_g,
        grant_env=fx["genv"], contract_env=fx["c_contract"], framework_contract_env=fx["fw_contract"],
        action="agent/session", target=fx["target"], arguments=fx["args"], executor_cfg=fx["exec_cfg"],
    )
    assert j_g.write_token_active is False
    assert r_g_neg.verdict == "REFUSE" and r_g_neg.refusal_code == "JOURNAL_FENCED", r_g_neg

    print(
        f"[PASS] S3-4 (_validate_session_contract_env:15927): concurrent CAS fence during evaluate_seal on "
        f"contract.seal -> REFUSE({r_c_pos.refusal_code}) and framework_contract.seal -> REFUSE({r_fw_pos.refusal_code}) "
        f"(swallowing JOURNAL_FENCED; write_token_active={j_c.write_token_active})! "
        f"(neg control grant.revocation.seal -> REFUSE({r_g_neg.refusal_code}))"
    )
    print("ALL S3-4 ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
