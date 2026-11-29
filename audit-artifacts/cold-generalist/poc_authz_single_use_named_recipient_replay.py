#!/usr/bin/env python3
"""PoC (authz/replay): identical-invocation retry on a single_use grant with recipient.mode = "name".

SPEC-06 §4 places the replay / crash-recovery lookup for named recipients AFTER Step 11a, but the
durable-closure check (Step 6a) runs first and a settled single-use grant is always closed by
SINGLE_USE_CONSUMED. The prose scopes 6a's INVOKE_REPLAY to "a new invocation_id"; the reference
refuses every invocation at 6a, so the legitimate caller can never fetch its stored receipt (nor see
`uncertain`). The same grant with recipient.mode = "key" returns the cached receipt.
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
TARGET = "mailbox:id/alice:work"
PROSE = [
    "spec/SPEC-06-grants-and-delegation.md:142   Step 6a: 'INVOKE_REPLAY if closed specifically by SINGLE_USE_CONSUMED (for a new invocation_id)'",
    "spec/SPEC-06-grants-and-delegation.md:159   Step 11a: '... and then execute the Step 3c local journal replay / crash-recovery check (INVOKE_REPLAY, cached receipt, or uncertain)'",
    "spec/SPEC-02-ledger-and-names.md:276         `consumed`: 'Identical invocation_id: perform zero second effect and return cached receipt'",
    "spec/SPEC-06-grants-and-delegation.md:75,80 're-invoking while uncertain returns UNCERTAIN'; repeated identical invocation_id returns the stored signed receipt",
    "profiles/PROFILE-mail-v1.md:68, profiles/PROFILE-agent-v1.md:57   duplicate invocation_id MUST return the original stored signed receipt",
    "tools/seallink_verifier.py:9293-9299 (Step 6a, no invocation_id distinction) runs before 9020-9028 (named-recipient replay check)",
]


def h32(label: str) -> str:
    return sl.sha256(f"poc-authz-su-name:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def spk(policy: dict) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def main() -> int:
    vec = json.loads((root / "vectors" / "trace-01-mail-offline-revoke.json").read_text())
    alice_grant, alice_owner, alice_seal = kp("t1-alice-grant"), kp("t1-alice-owner"), kp("t1-alice-seal")
    host_rcpt, agent, grantee_seal = kp("t1-host-receipt"), kp("t1-agent-req"), kp("poc-authz-su-grantee-seal")
    g0 = vec["grant"]["object"]["payload"]
    assert g0["issuer"]["role_policy"]["pks"] == [alice_grant["x"]], "fixture key labels changed"
    exec_cfg = vec["executor_config"]
    meta = vec["steps"][0]["actual_message_meta"]
    v = sv.Tier1Verifier()

    def scenario(label: str, recipient: dict, receipt_outcome: str) -> tuple[sv.VerifierResult, sv.VerifierResult]:
        gp = copy.deepcopy(g0)
        gp.pop("executor_ref")
        gp["executor"] = {"key": host_rcpt["x"], "name": "id/mail-host-a"}
        gp["recipient"] = recipient
        seal_pol = {"keys": {"grantee": grantee_seal["c"], "issuer": alice_seal["c"]}, "kind": "branch", "template": "single_use_1_of_2"}
        seal = {"script_policy": seal_pol, "txid": h32(label + "-seal"), "vout": 0}
        gp["revocation"] = {"construction": "W", "kind": "single_use", "mode": "seal", "seal": seal}
        env = sl.sign_envelope(gp, [alice_grant["sk"]])
        gid, itx, use = sl.object_id(gp), h32(label + "-itx"), h32(label + "-use")
        ip = {
            "action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "msg-2026-001"},
            "executor": {"key": host_rcpt["x"], "name": "id/mail-host-a"},
            "exp": 1795220300, "genesis": GENESIS, "iat": 1795220000, "network": "main", "nonce": h32(label + "-nonce"),
            "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "target": TARGET, "type": "seallink-invocation/1",
        }
        inv = sl.sign_envelope(ip, [agent["sk"]])
        chain = copy.deepcopy(vec["initial_chain_state"])
        prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
        chain["txs"][seal["txid"]] = {
            "confirmed_height": 749995, "inputs": [sv.make_segwit_input(h32(label + "-fund"), 0)],
            "outputs": {"0": {"script_pubkey_hex": spk(seal_pol), "spent_by_txid": use}, "1": {"script_pubkey_hex": spk({"kind": "key", "pk": alice_owner["c"]})}},
        }
        chain["txs"][itx] = {
            "confirmed_height": 749998, "inputs": [sv.make_segwit_input(seal["txid"], 1)],
            "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex(), "outputs": {},
        }
        # Grantee branch-0 spend carrying OP_RETURN 0x11 = content_addr(invocation), confirmed.
        chain["txs"][use] = {
            "confirmed_height": 750005, "inputs": [sv.make_single_use_spend_input(seal, branch=0)],
            "opreturn_hex": sl.encode_opreturn(0x11, sl.content_addr(inv), 0x00).hex(), "outputs": {},
        }
        rc_payload = {
            "action": "mail/read", "executor_name": "id/mail-host-a", "genesis": GENESIS, "grant_id": gid,
            "invocation_id": sl.object_id(ip), "network": "main", "outcome": receipt_outcome, "recorded_at": 1795220010,
            "tip_hash": chain["tip_hash"], "tip_height": chain["tip_height"], "type": "seallink-receipt/1",
        }
        if receipt_outcome == "executed":
            rc_payload["result_sha256"] = h32("result")
        receipt = sl.sign_envelope(rc_payload, [host_rcpt["sk"]])
        bundle = {
            "grants": [env], "manifests": copy.deepcopy(vec["initial_chain_state"]["manifests"]),
            "recipient_auth_proof": vec["ledger_state"]["recipient_auth_proof"], "recipient_manifest": vec["ledger_state"]["recipient_manifest"],
        }
        jr = sv.FencedJournal.from_dict({"journal_id": h32(label + "-journal")})
        ch = sv.ChainView(chain)
        first = v.verify_invocation(inv, bundle, ch, jr, exec_cfg, use_txid=use, receipt_env_for_cache=receipt, actual_message_meta=meta)
        retry = v.verify_invocation(inv, bundle, ch, jr, exec_cfg, use_txid=use, actual_message_meta=meta)
        return first, retry

    named = copy.deepcopy(g0["recipient"])
    keyed = {"key": agent["x"], "mode": "key"}
    n1, n2 = scenario("name-executed", named, "executed")
    k1, k2 = scenario("key-executed", keyed, "executed")
    nu1, nu2 = scenario("name-uncertain", named, "uncertain")
    ku1, ku2 = scenario("key-uncertain", keyed, "uncertain")

    def fmt(r: sv.VerifierResult) -> str:
        return f"{r.verdict} code={r.refusal_code} outcome={r.outcome} cached_receipt={r.cached_receipt_content_addr is not None}"

    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print("single_use grant, receipt outcome = executed, then the IDENTICAL signed invocation is re-sent:")
    print(f"  recipient.mode=key   first: {fmt(k1)}")
    print(f"                       retry: {fmt(k2)}")
    print(f"  recipient.mode=name  first: {fmt(n1)}")
    print(f"                       retry: {fmt(n2)}")
    print("  expected by prose (name): ADMIT with the stored signed receipt, zero second effect")
    print()
    print("single_use grant, receipt outcome = uncertain (unresolved effect), identical retry:")
    print(f"  recipient.mode=key   retry: {fmt(ku2)}")
    print(f"  recipient.mode=name  retry: {fmt(nu2)}")
    print("  expected by prose (name): UNCERTAIN (reservation retained)")
    ok = (
        n1.verdict == "ADMIT" and k1.verdict == "ADMIT"
        and k2.verdict == "ADMIT" and k2.cached_receipt_content_addr is not None
        and n2.verdict == "REFUSE" and n2.refusal_code == "INVOKE_REPLAY"
        and ku2.verdict == "UNCERTAIN"
        and nu2.verdict == "REFUSE" and nu2.refusal_code == "INVOKE_REPLAY"
    )
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
