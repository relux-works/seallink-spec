#!/usr/bin/env python3
"""
PoC ADM-01 — Contract `config_sha256` enforcement in SPEC-06 §4 Step 8 fails OPEN.

Normative text
  * SPEC-05 §2 (`SL-CONT-006`): "A runtime launcher that cannot reproduce `config_sha256` from the
    exact profile, skills, and tools it is about to launch MUST refuse to start
    (`CONTRACT_CONFIG_MISMATCH`)."
  * PROFILE-agent-v1 §6.1 (`SL-AGNT-005`): the bound contract "MUST carry `config_sha256`"; before
    `op = "start"` the host "MUST compute the hash of the assembled runtime profile ... and require
    exact equality with both `contract.config_sha256` and `arguments.config_sha256`".
  * SPEC-05 §1.3: "(b) any declared `machine_terms.config_sha256` equals `contract.config_sha256`"
    (`CONTRACT_TERMS_MISMATCH` on mismatch).

Verifier (`tools/seallink_verifier.py`, `_verify_backing_grant_chain`, "R3 B5 / R2-01" block):
    if req_cfg is not None:
        if (rt_cfg is not None and rt_cfg != req_cfg) or (arg_cfg is not None and arg_cfg != req_cfg):
            cfg_ok = False
  -> the runtime hash is compared ONLY when the executor happens to supply one. A launcher that
     never computed / cannot reproduce the hash (`executor_cfg.runtime_config_sha256` absent) is
     admitted for `agent/session` `start` on a config-pinned contract.
  -> a clause-level `machine_terms.config_sha256` silently REPLACES a missing
     `contract.config_sha256` instead of being required to equal it.

Exit status: 0 iff the fail-open admit reproduces (variant A); variants B/C are reported as well.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402

AGREED = rm._h32("cfg-agreed")


def run(fx: dict[str, Any]) -> str:
    """Stock conformance runner: fresh Tier1Verifier with RUNNERS.md defaults -> verify_invocation."""
    code = rm.execute_matrix_case({"runner": "invocation", "inputs": copy.deepcopy(fx)})
    return code or "ADMIT"


def rebuild(fx: dict[str, Any], *, contract_cfg: str | None, clause_cfg: str | None, arg_cfg: str) -> dict[str, Any]:
    """Re-issue contract + assents + grant + invocation of the stock agent/session fixture with chosen config pins."""
    f = copy.deepcopy(fx)
    c_obj = copy.deepcopy(f["bundle"]["contract"])
    clause = copy.deepcopy(f["bundle"]["disclosed_clauses"]["0"]["clause"])
    salt = f["bundle"]["disclosed_clauses"]["0"]["salt_hex"]
    if clause_cfg is not None:
        clause["machine_terms"]["config_sha256"] = clause_cfg
    if contract_cfg is None:
        c_obj.pop("config_sha256", None)
    else:
        c_obj["config_sha256"] = contract_cfg
    c_obj["clause_commitments"] = [sl.clause_commit(salt, clause)]
    cid = sl.object_id(c_obj)
    keys = f["_keys"]
    f["bundle"]["contract"] = c_obj
    f["bundle"]["disclosed_clauses"] = {"0": {"salt_hex": salt, "clause": clause}}
    f["bundle"]["contract_assents"] = [
        sl.sign_envelope(
            {**a["payload"], "target_id": cid},
            [keys["alice_gr"]["sk"] if a["payload"]["party_id"] == "client-1" else keys["agent_req"]["sk"]],
        )
        for a in f["bundle"]["contract_assents"]
    ]
    gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp["contract_id"] = cid
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["arguments"] = {**inv_p["arguments"], "config_sha256": arg_cfg}
    f["invocation"] = sl.sign_envelope(inv_p, [keys["agent_req"]["sk"]])
    rm._reanchor_grant(f, gp)  # re-signs grant, re-anchors 0x01, re-signs invocation with new proof_path
    return f


def show(label: str, got: str, expect_spec: str) -> bool:
    mark = "ok" if got == expect_spec else "!!"
    print(f"  [{mark}] {label:<88} -> {got:<24} (spec: {expect_spec})")
    return got == expect_spec


def main() -> int:
    base = rm._contract_fx()  # agent/session start, contract.config_sha256 = AGREED, runtime hash = AGREED
    inv = base["invocation"]["payload"]
    print(f"action={inv['action']} op={inv['arguments']['op']} contract.config_sha256={base['bundle']['contract']['config_sha256'][:16]}…")

    print("== Controls ==")
    c_ok = show("runtime_config_sha256 == contract.config_sha256", run(base), "ADMIT")
    wrong = copy.deepcopy(base)
    wrong["executor_cfg"]["runtime_config_sha256"] = rm._h32("some-other-runtime")
    c_ok &= show("runtime_config_sha256 != contract.config_sha256", run(wrong), "CONTRACT_CONFIG_MISMATCH")

    print("== Variant A: launcher never reproduced the hash (runtime_config_sha256 absent) ==")
    unset = copy.deepcopy(base)
    unset["executor_cfg"].pop("runtime_config_sha256")
    a_code = run(unset)
    a_bug = not show("agent/session start on config-pinned contract, NO runtime hash", a_code, "CONTRACT_CONFIG_MISMATCH")

    print("== Variant B: clause config substitutes for a contract that carries NO config_sha256 ==")
    other = rm._h32("clause-only-config")
    fb = rebuild(base, contract_cfg=None, clause_cfg=other, arg_cfg=other)
    fb["executor_cfg"].pop("runtime_config_sha256")
    b_code = run(fb)
    b_bug = not show("contract.config_sha256 ABSENT, machine_terms.config_sha256 = X, args = X, no runtime hash", b_code, "CONTRACT_TERMS_MISMATCH")

    print("== Variant C: clause config != contract config (refusal-code determinism) ==")
    fc = rebuild(base, contract_cfg=AGREED, clause_cfg=other, arg_cfg=AGREED)
    c_code = run(fc)
    c_bug = not show("machine_terms.config_sha256 != contract.config_sha256", c_code, "CONTRACT_TERMS_MISMATCH")

    print()
    print(f"controls ok={c_ok}  A fail-open={a_bug and a_code == 'ADMIT'}  B admitted={b_bug and b_code == 'ADMIT'}  C wrong-code={c_bug}")
    if c_ok and a_bug and a_code == "ADMIT":
        print("VULNERABLE: Step 8 admits a config-pinned agent session when the launcher supplies no runtime hash.")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
