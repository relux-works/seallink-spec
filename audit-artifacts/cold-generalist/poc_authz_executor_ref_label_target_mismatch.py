#!/usr/bin/env python3
"""PoC (authz/mail): executor_ref grants skip the per-target mailbox label binding.

PROFILE-mail-v1 §4 requires, for BOTH executor_ref and concrete-executor grants, that the holder's
confirmed manifest binds this provider for ("mail", <label of the invocation target>). The
reference resolves executor_ref.label (Step 10d) and then skips the target-label binding in
Step 11d whenever the grant carries executor_ref. A grant with executor_ref.label = "work" and
capability target mailbox:id/alice:personal is admitted by the "work" provider although the
holder's manifest binds nothing for ("mail","personal") there.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
PROSE = [
    "profiles/PROFILE-mail-v1.md:62   'for both executor_ref and concrete executor grants — that <owner_name>'s confirmed manifest binds this provider's exact NamePin for (\"mail\", <label>) (SERVICE_PROVIDER_UNBOUND if missing or mismatched)'",
    "spec/SPEC-06-grants-and-delegation.md:162   Step 11d target authority (fail-closed) -> GRANT_TARGET_UNAUTHORIZED / SERVICE_PROVIDER_UNBOUND",
    "tools/seallink_verifier.py:8759   `if \"executor_ref\" not in leaf_gp and not is_self_hosted:` (binding for the TARGET label only checked for concrete executors)",
    "tools/seallink_verifier.py:9960-9966   Step 10d matches (executor_ref.service_type, executor_ref.label) only",
]


def h32(label: str) -> str:
    return sl.sha256(f"poc-authz-eref:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def spk(policy: dict) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def main() -> int:
    vec = json.loads((root / "vectors" / "trace-01-mail-offline-revoke.json").read_text())
    alice_grant, alice_owner, host_rcpt, agent = kp("t1-alice-grant"), kp("t1-alice-owner"), kp("t1-host-receipt"), kp("t1-agent-req")
    g0 = vec["grant"]["object"]["payload"]
    assert g0["issuer"]["role_policy"]["pks"] == [alice_grant["x"]], "fixture key labels changed"
    alice_manifest = vec["ledger_state"]["alice_manifest"]
    alice_manifest = alice_manifest.get("object", alice_manifest)
    exec_cfg = vec["executor_config"]
    meta = vec["steps"][0]["actual_message_meta"]
    v = sv.Tier1Verifier()

    def attempt(label: str, target: str, use_executor_ref: bool) -> sv.VerifierResult:
        gp = copy.deepcopy(g0)
        gp["capabilities"] = [{"action": "mail/read", "target": target, "where": {"folder": {"in": ["Invoices"]}}}]
        if not use_executor_ref:
            gp.pop("executor_ref")
            gp["executor"] = {"key": host_rcpt["x"], "name": "id/mail-host-a"}
        seal = gp["revocation"]["seal"]
        seal["txid"] = h32(label + "-seal")
        env = sl.sign_envelope(gp, [alice_grant["sk"]])
        gid, itx = sl.object_id(gp), h32(label + "-itx")
        chain = copy.deepcopy(vec["initial_chain_state"])
        prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
        chain["txs"][seal["txid"]] = {
            "confirmed_height": 749995, "inputs": [sv.make_segwit_input(h32(label + "-fund"), 0)],
            "outputs": {"0": {"script_pubkey_hex": spk(seal["script_policy"])}, "1": {"script_pubkey_hex": spk({"kind": "key", "pk": alice_owner["c"]})}},
        }
        chain["txs"][itx] = {
            "confirmed_height": 749998, "inputs": [sv.make_segwit_input(seal["txid"], 1)],
            "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex(), "outputs": {},
        }
        ip = {
            "action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "msg-2026-001"},
            "executor": {"key": host_rcpt["x"], "name": "id/mail-host-a"},
            "exp": 1795220300, "genesis": GENESIS, "iat": 1795220000, "network": "main", "nonce": h32(label + "-nonce"),
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "target": target, "type": "seallink-invocation/1",
        }
        bundle = {
            "grants": [env], "manifests": copy.deepcopy(vec["initial_chain_state"]["manifests"]),
            "recipient_auth_proof": vec["ledger_state"]["recipient_auth_proof"], "recipient_manifest": vec["ledger_state"]["recipient_manifest"],
        }
        return v.verify_invocation(
            sl.sign_envelope(ip, [agent["sk"]]), bundle, sv.ChainView(chain), sv.FencedJournal.from_dict({"journal_id": h32(label + "-j")}),
            exec_cfg, actual_message_meta=meta,
        )

    r_ref = attempt("ref-personal", "mailbox:id/alice:personal", True)
    r_conc = attempt("conc-personal", "mailbox:id/alice:personal", False)
    r_ok = attempt("conc-work", "mailbox:id/alice:work", False)

    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print("holder manifest providers[]:", json.dumps([{k: (p[k] if k != 'provider' else p[k]['name']) for k in p} for p in alice_manifest.get("providers", [])]))
    print("executor under test: id/mail-host-a (bound ONLY for (mail, work))")
    print()
    print("grant: executor_ref{label: work} + capability target mailbox:id/alice:personal")
    print("  expected by prose : REFUSE SERVICE_PROVIDER_UNBOUND (no (mail, personal) binding for this provider)")
    print(f"  actual            : {r_ref.verdict} {r_ref.refusal_code} outcome={r_ref.outcome}")
    print("control: concrete executor + target mailbox:id/alice:personal")
    print(f"  actual            : {r_conc.verdict} {r_conc.refusal_code}")
    print("control: concrete executor + target mailbox:id/alice:work")
    print(f"  actual            : {r_ok.verdict} {r_ok.refusal_code}")
    ok = r_ref.verdict == "ADMIT" and r_conc.refusal_code == "SERVICE_PROVIDER_UNBOUND" and r_ok.verdict == "ADMIT"
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
