#!/usr/bin/env python3
"""
SESS-08 (LOW, integration-dependent) - bearer use silently skips the contract `config_sha256` and
`machine_clause_indices` checks when `contract_env` is handed over as raw canonical wire bytes.

Spec (SPEC-06 §5 item 2, SL-GRNT-013): on every bearer use, when the backing grant carries
`contract_id`, the executor MUST "fail closed (`SESSION_INVALID` / `CONTRACT_TERMS_MISMATCH`) if
`contract.machine_clause_indices` is non-empty without valid `disclosed_clauses`, verify
`runtime_config_sha256 == contract.config_sha256`".
CONFORMANCE.md §3 item 3 requires production executors to ingest "Raw wire byte ingress prior to
parsing", and `_verify_object_wire()` (used for every presented object) explicitly accepts `bytes`.

Code (tools/seallink_verifier.py, verify_bearer_session):
    gp, ... = self._validate_session_backing_grant(..., contract_env=contract_env, ...)   # accepts bytes OR dict
    ...
    if "contract_id" in gp and isinstance(contract_env, dict):      # <- raw argument, not the validated object
        ... disclosed-clause + config_sha256 enforcement ...
`_validate_session_contract_env` validates bytes just fine (wire, id, seal, window), but the
enforcement block below is guarded by `isinstance(contract_env, dict)` on the ORIGINAL argument,
so for bytes the whole block is skipped and the request is admitted.

Controls (dict contract_env): wrong runtime config -> CONTRACT_CONFIG_MISMATCH; undisclosed clauses -> refused.
Attack  (identical contract as canonical JCS bytes): both -> ADMIT, with a `session-use` debit.

Exit 0 iff the fail-open reproduces.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32
TGT = "station:id/station-a:slot1"


def main() -> int:
    fx = brm._contract_fx()
    K = fx["_keys"]
    now = fx["chain"]["now"]
    g = fx["bundle"]["grants"][0]
    contract = fx["bundle"]["contract"]
    contract_bytes = sl.jcs_encode(contract)
    assert contract["machine_clause_indices"] == [0] and contract["config_sha256"] == fx["executor_cfg"]["runtime_config_sha256"]

    v = sv.Tier1Verifier(enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal.from_dict({"journal_id": H("poc-sess-08-journal")})
    sp = {
        "executor": g["payload"]["executor"], "exp": now + 600, "genesis": brm.GENESIS_MAIN, "iat": now - 5, "network": "main",
        "nonce": H("poc-sess-08-open"), "op": "open",
        "proof_path": [{"grant_id": sl.object_id(g["payload"]), "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}],
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": TGT, "unit": "starts", "window": "term"}],
        "slot_binding": "slot-1", "type": "seallink-session-open/1",
    }
    r_open = v.verify_session_open(sl.sign_envelope(sp, [K["agent_req"]["sk"]]), fx["bundle"], sv.ChainView(copy.deepcopy(fx["chain"])), j, fx["executor_cfg"])
    print(f"[setup] contract-bound session open                           : {r_open.verdict} {r_open.refusal_code}")
    if r_open.verdict != "ADMIT":
        print("FIXTURE ERROR")
        return 2
    tok = r_open.details["bearer_token"]
    drifted_cfg = {**fx["executor_cfg"], "runtime_config_sha256": H("poc-sess-08-drifted-runtime-config")}

    def use(contract_env, executor_cfg, disclosed):
        n0 = len(j.entries)
        r = v.verify_bearer_session(
            tok, "slot-1", sv.ChainView(copy.deepcopy(fx["chain"])), j, grant_env=g, contract_env=contract_env,
            action="agent/session", target=TGT, arguments=copy.deepcopy(fx["invocation"]["payload"]["arguments"]),
            executor_cfg=executor_cfg, disclosed_clauses=disclosed,
        )
        return r.verdict, r.refusal_code, len(j.entries) - n0

    clauses = fx["bundle"]["disclosed_clauses"]
    pos = use(contract, fx["executor_cfg"], clauses)
    neg_cfg = use(contract, drifted_cfg, clauses)
    neg_cl = use(contract, fx["executor_cfg"], None)
    atk_cfg = use(contract_bytes, drifted_cfg, None)
    atk_cl = use(contract_bytes, fx["executor_cfg"], None)
    print(f"[positive control] dict contract, matching runtime config      : {pos[:2]}")
    print(f"[negative control] dict contract, DRIFTED runtime config       : {neg_cfg[:2]}")
    print(f"[negative control] dict contract, clauses NOT disclosed        : {neg_cl[:2]}")
    print(f"[ATTACK] bytes contract, DRIFTED runtime config, no clauses    : {atk_cfg[:2]}  journal writes={atk_cfg[2]}")
    print(f"[ATTACK] bytes contract, clauses NOT disclosed                 : {atk_cl[:2]}  journal writes={atk_cl[2]}")
    print("         spec-expected: REFUSE (CONTRACT_CONFIG_MISMATCH resp. SESSION_INVALID / CONTRACT_TERMS_MISMATCH)")
    # Related observation (same class as the admission-path fail-open): the runtime hash is only compared when
    # the executor config happens to carry one (`rt_cfg is not None and rt_cfg != req_cfg`).
    no_rt_cfg = {k: val for k, val in fx["executor_cfg"].items() if k != "runtime_config_sha256"}
    obs = use(contract, no_rt_cfg, clauses)
    print(f"[observation] dict contract, executor_cfg WITHOUT runtime_config_sha256: {obs[:2]}  (SPEC-06 §5.2: 'verify runtime_config_sha256 == contract.config_sha256')")

    if not (pos[:2] == ("ADMIT", None) and neg_cfg[:2] == ("REFUSE", "CONTRACT_CONFIG_MISMATCH") and neg_cl[0] == "REFUSE"):
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    if atk_cfg[:2] == ("ADMIT", None) and atk_cl[:2] == ("ADMIT", None):
        print("RESULT: VULNERABLE - identical contract presented as raw wire bytes bypasses config_sha256 and clause-disclosure enforcement")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
