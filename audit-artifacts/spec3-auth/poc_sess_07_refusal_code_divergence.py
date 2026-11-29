#!/usr/bin/env python3
"""
SESS-07 (LOW) - Refusal-code determinism: optional-module paths return a different FIRST refusal
code than the normative text prescribes (CONFORMANCE.md §2.1: "MUST emit the exact first refusal
code prescribed ..."; §4: dual implementations must agree byte-for-byte on refusal codes).

Each row feeds ONE input to the real verifier (single defect; D2 is an ordering case with two
defects) and compares the observed code with the code named by the cited spec sentence. A control column shows the core invocation pipeline
(SPEC-06 §4) returning the prescribed code for the same defect where applicable.

  A  bearer use, contract.machine_clause_indices non-empty, disclosed_clauses omitted
       spec SPEC-06 §5.2: "fail closed (SESSION_INVALID / CONTRACT_TERMS_MISMATCH)"       code: CONTRACT_CONFIG_MISMATCH
  B  federation, grant.not_after_height > issuer_name_expiry_at_issuance
       spec SPEC-07 §3: "... -> GRANT_WINDOW_CLOSED"                                      code: CHAIN_FRAME_INVALID
  C1 federation, contract omitted            spec SPEC-07 §3: CONTRACT_NOT_PRESENTED       code: FEDERATION_POLICY_DENIED
  C2 federation, wrong contract presented    spec SPEC-07 §3: CONTRACT_ID_MISMATCH         code: FEDERATION_POLICY_DENIED
  C3 federation, contract seal spent         spec SPEC-07 §3: SEAL_SPENT                   code: FEDERATION_POLICY_DENIED
  C4 federation, contract not_after_unix hit spec SPEC-07 §3: GRANT_WINDOW_CLOSED          code: FEDERATION_POLICY_DENIED
  D1 migration activate, seallink-migration/1 not signed by source receipt_key
       spec SPEC-07 §2.2 step 4: "fail closed (SERVICE_PROVIDER_UNBOUND if holder's manifest
       does not pin dest_executor, SERVICE_MIGRATION_INVALID otherwise)"                  code: WIRE_SIGNATURE
  D2 migration activate, wrong local_executor_pin AND non-object export_bundle
       spec SPEC-07 §2.2 step 4: "MUST check local_executor_pin FIRST (GRANT_EXECUTOR_MISMATCH ...)"
                                                                                          code: SERVICE_MIGRATION_INVALID

Exit 0 iff every listed divergence reproduces.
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
ROWS: list[tuple[str, str, tuple, str, str]] = []


def row(tag: str, what: str, observed: tuple, prescribed: str, control: str = "") -> None:
    ROWS.append((tag, what, observed, prescribed, control))


def invocation(fx: dict, chain: dict | None = None, bundle: dict | None = None, meta: dict | None = None) -> tuple:
    r = sv.Tier1Verifier().verify_invocation(
        fx["invocation"], bundle if bundle is not None else fx["bundle"], sv.ChainView(copy.deepcopy(chain or fx["chain"])),
        sv.FencedJournal.from_dict({"journal_id": H("poc-sess-07-inv")}), fx["executor_cfg"], actual_message_meta=meta,
    )
    return r.verdict, r.refusal_code


def federation(grant: dict, chain: dict, ctx_extra: dict) -> tuple:
    v = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])
    ctx = {"phase": "screening", "peer_id": "id/peer-b", **ctx_extra}
    r = v.verify_federation_disclosure(
        {"trusted_peers": ["id/peer-b"]}, ctx, grant, chain=sv.ChainView(copy.deepcopy(chain)),
        journal=sv.FencedJournal.from_dict({"journal_id": H("poc-sess-07-fed")}),
    )
    return r.verdict, r.refusal_code


def main() -> int:
    controls_ok = True

    # ------------------------------------------------------------------ A: bearer use, undisclosed clauses
    fx = brm._contract_fx()
    K = fx["_keys"]
    now = fx["chain"]["now"]
    g = fx["bundle"]["grants"][0]
    gid = sl.object_id(g["payload"])
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    tgt = "station:id/station-a:slot1"
    vb = sv.Tier1Verifier(enabled_modules=["core", "bearer-sessions"])
    jb = sv.FencedJournal.from_dict({"journal_id": H("poc-sess-07-bearer")})
    sp = {"executor": g["payload"]["executor"], "exp": now + 600, "genesis": brm.GENESIS_MAIN, "iat": now - 5, "network": "main",
          "nonce": H("poc-sess-07-open"), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
          "quotas": [{"kind": "seallink/count", "max": "5", "resource": tgt, "unit": "starts", "window": "term"}],
          "slot_binding": "slot-1", "type": "seallink-session-open/1"}
    r_open = vb.verify_session_open(sl.sign_envelope(sp, [K["agent_req"]["sk"]]), fx["bundle"], sv.ChainView(copy.deepcopy(fx["chain"])), jb, fx["executor_cfg"])
    tok = r_open.details.get("bearer_token") if r_open.verdict == "ADMIT" else None

    def use(disclosed):
        r = vb.verify_bearer_session(
            tok, "slot-1", sv.ChainView(copy.deepcopy(fx["chain"])), jb, grant_env=g, contract_env=fx["bundle"]["contract"],
            action="agent/session", target=tgt, arguments=fx["invocation"]["payload"]["arguments"], executor_cfg=fx["executor_cfg"],
            disclosed_clauses=disclosed,
        )
        return r.verdict, r.refusal_code

    a_pos = use(fx["bundle"]["disclosed_clauses"]) if tok else ("NO-SESSION", None)
    controls_ok &= a_pos == ("ADMIT", None)
    b_open = {k: v for k, v in fx["bundle"].items() if k != "disclosed_clauses"}
    r_open2 = vb.verify_session_open(
        sl.sign_envelope({**sp, "nonce": H("poc-sess-07-open2")}, [K["agent_req"]["sk"]]), b_open, sv.ChainView(copy.deepcopy(fx["chain"])),
        sv.FencedJournal.from_dict({"journal_id": H("poc-sess-07-bearer2")}), fx["executor_cfg"])
    row("A", "bearer use, machine clauses not disclosed", use(None), "SESSION_INVALID|CONTRACT_TERMS_MISMATCH",
        f"use w/ clauses={a_pos}; session OPEN w/o clauses={(r_open2.verdict, r_open2.refusal_code)}")

    # ------------------------------------------------------------------ B: federation issuer-name-expiry bound
    fb = brm._base_invocation_fixture()
    gp = copy.deepcopy(fb["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]
    brm._reanchor_grant(fb, gp)
    b_pos = federation(fb["bundle"]["grants"][0], fb["chain"], {"issuance_txid": fb["invocation"]["payload"]["proof_path"][0]["issuance_txid"]})
    controls_ok &= b_pos == ("ADMIT", None)
    fb2 = brm._base_invocation_fixture()
    gp2 = copy.deepcopy(gp)
    gp2["not_after_height"] = 785001  # issuer name last updated at 749000, expiry depth 36000 -> expiry-at-issuance 785000
    brm._reanchor_grant(fb2, gp2)
    row("B", "federation, not_after_height > issuer_name_expiry_at_issuance",
        federation(fb2["bundle"]["grants"][0], fb2["chain"], {"issuance_txid": fb2["invocation"]["payload"]["proof_path"][0]["issuance_txid"]}),
        "GRANT_WINDOW_CLOSED", f"baseline fed={b_pos}; core invocation={invocation(fb2, meta={'folder': 'Invoices'})}")

    # ------------------------------------------------------------------ C: federation contract failures
    fc = brm._contract_fx()
    gc = fc["bundle"]["grants"][0]
    itc = fc["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    contract = fc["bundle"]["contract"]
    c_pos = federation(gc, fc["chain"], {"issuance_txid": itc, "contract": contract})
    controls_ok &= c_pos == ("ADMIT", None)
    row("C1", "federation, contract omitted", federation(gc, fc["chain"], {"issuance_txid": itc}), "CONTRACT_NOT_PRESENTED",
        f"core invocation={invocation(fc, bundle={k: v for k, v in fc['bundle'].items() if k != 'contract'})}")
    wrong = {**contract, "contract_salt": H("poc-sess-07-other-contract")}
    row("C2", "federation, different contract presented", federation(gc, fc["chain"], {"issuance_txid": itc, "contract": wrong}),
        "CONTRACT_ID_MISMATCH", f"core invocation={invocation(fc, bundle={**fc['bundle'], 'contract': wrong})}")
    ch_sp = copy.deepcopy(fc["chain"])
    cs = contract["seal"]
    ch_sp["txs"][cs["txid"]]["outputs"]["0"]["spent_by_txid"] = H("poc-sess-07-cseal-spend")
    ch_sp["txs"][H("poc-sess-07-cseal-spend")] = {"confirmed_height": 750005, "inputs": [sv.make_segwit_input(cs["txid"], 0)], "outputs": {}}
    row("C3", "federation, contract seal spent", federation(gc, ch_sp, {"issuance_txid": itc, "contract": contract}), "SEAL_SPENT",
        f"core invocation={invocation(fc, chain=ch_sp)}")
    # contract with an elapsed calendar cutoff (issuer re-binds the grant to it)
    fn = brm._contract_fx()
    c_nau = {**fn["bundle"]["contract"], "window": {**fn["bundle"]["contract"]["window"], "not_after_unix": fn["chain"]["now"]}}
    gpn = {**copy.deepcopy(fn["bundle"]["grants"][0]["payload"]), "contract_id": sl.object_id(c_nau)}
    brm._reanchor_grant(fn, gpn)
    row("C4", "federation, now >= contract.window.not_after_unix",
        federation(fn["bundle"]["grants"][0], fn["chain"], {"issuance_txid": fn["invocation"]["payload"]["proof_path"][0]["issuance_txid"], "contract": c_nau}),
        "GRANT_WINDOW_CLOSED", "vector d16-bnd-federation-contract-not-after-unix-exact-eq-refuse pins FEDERATION_POLICY_DENIED")

    # ------------------------------------------------------------------ D: migration activate
    fm = brm._base_invocation_fixture()
    d_pin = {"name": "id/mail-host-b", "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-07-dest-owner")["comp"]},
             "registration": {"txid": H("poc-sess-07-dest-reg"), "vout": 0}}
    mid = H("poc-sess-07-mig")
    inv = {"holder_name": "id/alice", "items": [], "migration_id": mid, "service_type": "mail"}
    jc = H("poc-sess-07-jc")
    m_p = {"dest_executor": d_pin, "genesis": brm.GENESIS_MAIN,
           "holder": {"name": "id/alice", "owner_policy": fm["_alice_owner_pol"], "registration": fm["_alice_reg"]},
           "inventory_sha256": sl.sha256(sl.jcs_encode(inv)).hex(), "issued_at": fm["chain"]["now"], "journal_commitment": jc, "journal_pos": 1,
           "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
           "source_executor": {"name": "id/mail-host-a", "owner_policy": fm["_host_owner_pol"], "registration": fm["_host_reg"]},
           "type": "seallink-migration/1"}
    eb = {"inventory": inv, "source_journal_commitment": jc, "source_journal_pos": 1}

    def mig(env, export_bundle, pin, mode="activate"):
        v = sv.Tier1Verifier(enabled_modules=["core", "service-migration"])
        r = v.verify_migration(env, export_bundle, sv.FencedJournal.from_dict({"journal_id": H("poc-sess-07-mj")}),
                               sv.ChainView(copy.deepcopy(fm["chain"])), fm["bundle"]["manifests"], local_executor_pin=pin, mode=mode)
        return r.verdict, r.refusal_code

    good_env = sl.sign_envelope(m_p, [fm["_keys"]["host_rcpt"]["sk"]])
    d_pos = mig(good_env, eb, d_pin, mode="stage")
    controls_ok &= d_pos == ("ADMIT", None)
    stranger_env = sl.sign_envelope(m_p, [brm._kp("poc-sess-07-stranger")["sk"]])
    row("D1", "migration activate, signed by a non-source key", mig(stranger_env, eb, d_pin), "SERVICE_MIGRATION_INVALID",
        f"correctly-signed stage={d_pos}; vector stranger-signed-migration-rejected pins WIRE_SIGNATURE")
    wrong_pin = {**d_pin, "registration": {"txid": H("poc-sess-07-other-reg"), "vout": 0}}
    row("D2", "migration activate, wrong local pin + non-object export_bundle", mig(good_env, [], wrong_pin), "GRANT_EXECUTOR_MISMATCH",
        f"wrong pin + well-formed bundle={mig(good_env, eb, wrong_pin)}")

    # ------------------------------------------------------------------ report
    all_div = True
    for tag, what, observed, prescribed, control in ROWS:
        allowed = prescribed.split("|")
        diverges = observed[0] == "REFUSE" and observed[1] not in allowed
        all_div &= diverges
        print(f"[{tag:2}] {what}")
        print(f"      observed : {observed}")
        print(f"      spec     : REFUSE {prescribed}   -> {'DIVERGES' if diverges else 'matches'}")
        if control:
            print(f"      control  : {control}")
    if not controls_ok:
        print("RESULT: a positive control failed - inconclusive")
        return 2
    if all_div:
        print(f"RESULT: REPRODUCED - {len(ROWS)}/{len(ROWS)} inputs return a refusal code other than the one the spec prescribes")
        return 0
    print("RESULT: not (fully) reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
