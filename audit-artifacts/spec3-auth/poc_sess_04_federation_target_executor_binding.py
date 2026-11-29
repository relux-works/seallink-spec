#!/usr/bin/env python3
"""
SESS-04 (LOW) - Phase-2 PII disclosure does not enforce `target_executor == grant.executor.name`
once `expected_target_executor` (policy.local_executor_name) is configured.

Spec (SPEC-07 §3 table, Phase 2, SL-SERV-004):
  * grant "with concrete isolated vault `executor` (matching `expected_target_executor` when configured)"
  * owner command "`target_executor == grant.executor.name` [and `expected_target_executor`]"
  * "wrong `target_executor` ... preserves `DEVICE_UNAUTHORIZED`"
i.e. BOTH equalities must hold when the vault has an expected executor configured.

Code (tools/seallink_verifier.py, verify_federation_disclosure, Phase 2):
    expected_target_executor=policy.get("local_executor_name") or gp["executor"]["name"],
The `or` REPLACES the grant-executor comparison instead of adding to it, and the grant's
`executor.name` is never compared with `local_executor_name`. A vault configured with its own
name therefore honours a PII grant that pins a DIFFERENT concrete executor, as long as the
approval command names the vault.

Controls:
  positive : consistent grant/command, no expected executor                        -> ADMIT
  negative : command targets id/vault-local, grant pins id/mail-host-a, NO expected
             executor configured                                                   -> DEVICE_UNAUTHORIZED
  negative : expected executor = id/vault-local, command targets the grant executor -> DEVICE_UNAUTHORIZED
Attack   : expected executor = id/vault-local, command targets id/vault-local,
           grant pins id/mail-host-a                                               -> ADMIT (spec: refuse)

Exit 0 iff the vulnerability reproduces.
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
PEER = "id/peer-b"


def build(command_target: str) -> dict:
    """Phase-2 fixture: alice (autonomous) issues a named-recipient grant pinning executor id/mail-host-a
    and signs an L2 approve-pii-disclosure command with `target_executor = command_target`."""
    fx = brm._base_invocation_fixture()
    K = fx["_keys"]
    dev, dseal = brm._kp("poc-sess-04-l2-device"), brm._kp("poc-sess-04-l2-seal")
    dseal_pol = {"kind": "key", "pk": dseal["comp"]}
    dseal_txid = H("poc-sess-04-l2-seal-tx")
    fx["chain"]["txs"][dseal_txid] = {"confirmed_height": 749990, "outputs": {"0": {"script_pubkey_hex": brm._spk_hex(dseal_pol)}}}
    dhead, dproofs = brm.make_salted_device_set(
        "id/alice",
        [{"alg": "bip340", "ceiling": 2, "key": dev["xonly"], "label": "l2", "presence": True,
          "seal": {"script_policy": dseal_pol, "txid": dseal_txid, "vout": 0}}],
        salt_prefix="poc-sess-04",
    )
    aman = brm.bind_sets_manifest(
        fx["chain"], "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], device_head=dhead, extra_link={"grant": K["alice_gr"]["xonly"]}
    )
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {
        "mode": "name",
        "name": PEER,
        "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-04-peer-owner")["comp"]},
        "registration": {"txid": H("poc-sess-04-peer-reg"), "vout": 0},
    }
    brm._reanchor_grant(fx, gp)
    g_env = fx["bundle"]["grants"][0]
    assert g_env["payload"]["executor"]["name"] == "id/mail-host-a"
    now = fx["chain"]["now"]
    cmd = sl.sign_envelope(
        {
            "arguments": {"fields_sha256": H("poc-sess-04-fields"), "grant_id": sl.object_id(g_env["payload"]),
                          "recipient_name": PEER, "route_mode": "direct"},
            "command": "approve-pii-disclosure",
            "exp": now + 300,
            "genesis": brm.GENESIS_MAIN,
            "iat": now - 10,
            "level": 2,
            "network": "main",
            "nonce": H("poc-sess-04-nonce-" + command_target),
            "owner": "id/alice",
            "target_executor": command_target,
            "type": "seallink-owner-command/1",
        },
        [dev["sk"]],
    )
    ctx = {
        "phase": "pii_disclosure",
        "fields_sha256": H("poc-sess-04-fields"),
        "issuance_txid": fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"],
        "route_hops": [{"actor": PEER, "role": "counterparty"}],
        "approval_command": cmd,
        "device_proof": dproofs[0],
        "manifests": {sl.content_addr(aman): aman},
    }
    return {"chain": fx["chain"], "grant": g_env, "ctx": ctx}


def run(f: dict, policy: dict) -> tuple[str, str | None]:
    v = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])
    r = v.verify_federation_disclosure(
        policy, f["ctx"], f["grant"], chain=sv.ChainView(copy.deepcopy(f["chain"])),
        journal=sv.FencedJournal.from_dict({"journal_id": H("poc-sess-04-journal")}),
    )
    return r.verdict, r.refusal_code


def main() -> int:
    consistent = build("id/mail-host-a")   # command targets the grant's executor
    mismatched = build("id/vault-local")   # command targets a DIFFERENT executor than the grant pins
    base_pol = {"trusted_peers": [PEER]}
    vault_pol = {"trusted_peers": [PEER], "local_executor_name": "id/vault-local"}

    pos = run(consistent, base_pol)
    neg1 = run(mismatched, base_pol)
    neg2 = run(consistent, vault_pol)
    atk = run(mismatched, vault_pol)
    print("grant.executor.name = id/mail-host-a")
    print(f"[positive control] cmd.target=id/mail-host-a, no expected executor         : {pos}")
    print(f"[negative control] cmd.target=id/vault-local, no expected executor         : {neg1}")
    print(f"[negative control] cmd.target=id/mail-host-a, expected=id/vault-local      : {neg2}")
    print(f"[ATTACK]           cmd.target=id/vault-local, expected=id/vault-local      : {atk}")
    print("           spec-expected: REFUSE (target_executor MUST equal grant.executor.name AND expected_target_executor;")
    print("                          grant executor MUST match expected_target_executor when configured)")

    if not (pos == ("ADMIT", None) and neg1 == ("REFUSE", "DEVICE_UNAUTHORIZED") and neg2[0] == "REFUSE"):
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    if atk == ("ADMIT", None):
        print("RESULT: VULNERABLE - vault id/vault-local approved PII disclosure under a grant pinned to executor id/mail-host-a")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
