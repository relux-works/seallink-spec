#!/usr/bin/env python3
"""PoC (authz): refusal codes / precedence where the SPEC-06 §4 prose and the reference verifier disagree.

Four independent inputs (single- and two-defect) for which a blind implementer following the prose
emits a different first refusal code than tools/seallink_verifier.py:

  A. Step 11a named recipient: missing recipient_auth_proof / broken Merkle proof
     (prose + registry: AUTH_KEY_UNPINNED; code: WIRE_SIGNATURE / MANIFEST_MISMATCH).
  B. invocation genesis mismatch + expired window (prose: Step 2a before 4b; code: CHAIN_MISMATCH first).
  C. Step 10a issuer-expiry bound + Step 10c bad anchor (prose: GRANT_WINDOW_CLOSED first; code: CHAIN_FRAME_INVALID).
  D. conclusive contract-seal script mismatch (prose: CONTRACT_SEAL_MISSING; code: SEAL_UNAVAILABLE).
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


def h32(label: str) -> str:
    return sl.sha256(f"poc-authz-prec:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def spk(policy: dict) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def main() -> int:
    vec = json.loads((root / "vectors" / "trace-01-mail-offline-revoke.json").read_text())
    cases = {c["id"]: c for c in json.loads((root / "vectors" / "security-conformance.json").read_text())["cases"]}
    alice_grant, alice_owner, agent = kp("t1-alice-grant"), kp("t1-alice-owner"), kp("t1-agent-req")
    g0 = vec["grant"]["object"]["payload"]
    assert g0["issuer"]["role_policy"]["pks"] == [alice_grant["x"]], "fixture key labels changed"
    inv_ok = vec["steps"][0]["invocation"]["object"]
    meta = vec["steps"][0]["actual_message_meta"]
    exec_cfg = vec["executor_config"]
    base_bundle = {
        "grants": [vec["grant"]["object"]], "manifests": copy.deepcopy(vec["initial_chain_state"]["manifests"]),
        "recipient_auth_proof": vec["ledger_state"]["recipient_auth_proof"], "recipient_manifest": vec["ledger_state"]["recipient_manifest"],
    }
    v = sv.Tier1Verifier()
    n = [0]

    def run(inv: dict, bundle: dict | None = None, chain: dict | None = None) -> str:
        n[0] += 1
        r = v.verify_invocation(
            inv, bundle or base_bundle, sv.ChainView(chain or vec["initial_chain_state"]),
            sv.FencedJournal.from_dict({"journal_id": h32(f"j{n[0]}")}), exec_cfg, actual_message_meta=meta,
        )
        return f"{r.verdict} {r.refusal_code}"

    results: list[tuple[str, str, str, str, bool]] = []

    # A. Step 11a
    b = copy.deepcopy(base_bundle)
    b.pop("recipient_auth_proof")
    got = run(inv_ok, bundle=b)
    results.append(("A1 named recipient, recipient_auth_proof missing",
                    "spec/SPEC-06-grants-and-delegation.md:159 (Step 11a lists AUTH_KEY_UNPINNED); registry/refusal-codes.json:46 ('Manifest lacks sets.auth pin, set-head/Merkle proof fails verification, ...'); code tools/seallink_verifier.py:8848",
                    "REFUSE AUTH_KEY_UNPINNED", got, got == "REFUSE WIRE_SIGNATURE"))
    b = copy.deepcopy(base_bundle)
    b["recipient_auth_proof"]["proof"]["steps"][0]["hash"] = "00" * 32
    got = run(inv_ok, bundle=b)
    results.append(("A2 named recipient, sets.auth Merkle proof broken",
                    "registry/refusal-codes.json:46 (AUTH_KEY_UNPINNED: 'set-head/Merkle proof fails verification'); code tools/seallink_verifier.py:8849",
                    "REFUSE AUTH_KEY_UNPINNED", got, got == "REFUSE MANIFEST_MISMATCH"))

    # B. genesis pin vs Step 2a / 2b
    p = copy.deepcopy(inv_ok["payload"])
    p["genesis"] = "11" * 32
    p["exp"] = p["iat"] + 1
    got = run(sl.sign_envelope(p, [agent["sk"]]))
    results.append(("B1 invocation.genesis wrong + expired window",
                    "spec/SPEC-06-grants-and-delegation.md:127 (2a INVOKE_TIME_INVALID) precedes :135 (4b chain/genesis pin CHAIN_MISMATCH); code tools/seallink_verifier.py:8897-8901",
                    "REFUSE INVOKE_TIME_INVALID", got, got == "REFUSE CHAIN_MISMATCH"))
    p = copy.deepcopy(inv_ok["payload"])
    p["genesis"] = "11" * 32
    p["executor"]["name"] = "id/some-other-host"
    got = run(sl.sign_envelope(p, [agent["sk"]]))
    results.append(("B2 invocation.genesis wrong + foreign executor",
                    "spec/SPEC-06-grants-and-delegation.md:128 (2b GRANT_EXECUTOR_MISMATCH) precedes :135 (4b); code tools/seallink_verifier.py:8897-8903",
                    "REFUSE GRANT_EXECUTOR_MISMATCH", got, got == "REFUSE CHAIN_MISMATCH"))

    # C. Step 10a expiry bound vs Step 10c anchor frame
    gp = copy.deepcopy(g0)
    name_expiry = sv.DEFAULT_BINDING_PROFILES["main"].name_expiry_blocks
    gp["not_after_height"] = 749000 + name_expiry + 5000  # beyond issuer_name_expiry_at_issuance (last update 749000)
    seal = gp["revocation"]["seal"]
    seal["txid"] = h32("c-seal")
    env = sl.sign_envelope(gp, [alice_grant["sk"]])
    gid, itx = sl.object_id(gp), h32("c-itx")
    chain = copy.deepcopy(vec["initial_chain_state"])
    prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}
    chain["txs"][seal["txid"]] = {
        "confirmed_height": 749995, "inputs": [sv.make_segwit_input(h32("c-fund"), 0)],
        "outputs": {"0": {"script_pubkey_hex": spk(seal["script_policy"])}, "1": {"script_pubkey_hex": spk({"kind": "key", "pk": alice_owner["c"]})}},
    }
    chain["txs"][itx] = {
        "confirmed_height": 749998, "inputs": [sv.make_segwit_input(seal["txid"], 1)],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex(), "outputs": {},
    }
    bc = copy.deepcopy(base_bundle)
    bc["grants"] = [env]
    ip = copy.deepcopy(inv_ok["payload"])
    ip["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
    inv_c = sl.sign_envelope(ip, [agent["sk"]])
    single = run(inv_c, bundle=bc, chain=chain)
    chain_bad = copy.deepcopy(chain)
    chain_bad["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, "ab" * 32, 0x00).hex()
    got = run(inv_c, bundle=bc, chain=chain_bad)
    results.append((f"C  not_after_height > issuer name expiry at issuance (alone: {single}) + wrong 0x01 commitment",
                    "spec/SPEC-06-grants-and-delegation.md:152 (10a incl. expiry bound -> GRANT_WINDOW_CLOSED) precedes :154 (10c frame -> CHAIN_FRAME_INVALID); code tools/seallink_verifier.py:9858-9860 before 9889-9899",
                    "REFUSE GRANT_WINDOW_CLOSED", got, single == "REFUSE GRANT_WINDOW_CLOSED" and got == "REFUSE CHAIN_FRAME_INVALID"))

    # D. contract seal conclusive mismatch
    ci = copy.deepcopy(cases["d7-b10-issuance-prep-without-assent-addrs-admit"]["inputs"])
    cseal = ci["bundle"]["contract"]["seal"]
    ci["chain"]["txs"][cseal["txid"]]["outputs"][str(cseal["vout"])]["script_pubkey_hex"] = "0014" + "ab" * 20
    rd = v.verify_invocation(ci["invocation"], ci["bundle"], sv.ChainView(ci["chain"]), sv.FencedJournal.from_dict(ci["journal"]), ci["executor_cfg"])
    got = f"{rd.verdict} {rd.refusal_code}"
    results.append(("D  contract seal: confirmed output carries a DIFFERENT script than contract.seal.script_policy",
                    "spec/SPEC-05-contracts-and-credentials.md:56 ('CONTRACT_SEAL_MISSING on conclusive absence/mismatch; SEAL_UNAVAILABLE on inconclusive read'); spec/SPEC-06-grants-and-delegation.md:149; code tools/seallink_verifier.py:9561-9565 -> 1938-1939",
                    "REFUSE CONTRACT_SEAL_MISSING", got, got == "REFUSE SEAL_UNAVAILABLE"))

    all_ok = True
    for title, cite, want, got, diverges in results:
        print(title)
        print(f"    rule              : {cite}")
        print(f"    expected by prose : {want}")
        print(f"    actual            : {got}   -> {'DIVERGES' if diverges else 'no divergence reproduced'}")
        all_ok = all_ok and diverges
    print()
    print("RESULT: CONFIRMED" if all_ok else "RESULT: NOT REPRODUCED")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
