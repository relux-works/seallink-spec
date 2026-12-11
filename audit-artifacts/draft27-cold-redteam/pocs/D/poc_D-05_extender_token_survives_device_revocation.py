#!/usr/bin/env python3
"""D-05 PoC: a bearer token rotated in by a (later revoked) extender device survives that device's revocation.

Model (driven through the UNMODIFIED reference Tier1Verifier APIs, same construction as
build_security_suite.execute_security_case for runner `session_lifecycle`):

  * Grant: Alice -> recipient {mode:"name", name:"id/alice-acct-agent"} (mail/read, 5 reads term quota).
  * Recipient id/alice-acct-agent enrolls TWO sets.auth devices: A (honest) and B (later compromised),
    each with its own AuthEntry seal (exact fixture shape of tools/build_draft21_suite.py d21-fix24 cases).
  * t0  device A opens session S (opener_auth_seal = A.seal), token T_A.
  * t1  device B (compromised) sends a lawful `extend` of S with its own caller-chosen bearer_token T_B
        -> token rotated, T_A retired (A locked out).
  * t2  Bob notices and revokes device B by spending B's AuthEntry seal (the documented fast-to-halt
        mechanism for a compromised device).
  * t3  attacker uses T_B  -> EXPLOIT: ADMIT (B's revocation never reaches the token it minted).
  Negative controls:
  * honest token T_A after rotation -> SESSION_INVALID (lock-out of the honest device);
  * spending A's (opener) seal instead -> T_B refused SESSION_INVALID (only the opener seal is tracked);
  * B cannot extend AFTER its own seal is spent (auth fails) -> shows the window is "extend-before-revoke".

Attacker: holder of one compromised sets.auth device key of the recipient name (no other keys).
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv, rm = U.sl, U.sv, U.rm
h32, kp, spk_hex = U.h32, U.kp, U.spk_hex
R = U.Result("D-05")


def norm(ch, ctx):
    c = copy.deepcopy(ch)
    rm.normalize_chain_fixture(c, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)
    return c


def build():
    fx = rm._base_invocation_fixture()
    now0 = fx["chain"]["now"]
    kA, sA = kp("poc-d05-authA"), kp("poc-d05-asealA")
    kB, sB = kp("poc-d05-authB"), kp("poc-d05-asealB")
    polA = {"kind": "key", "pk": sA["comp"]}
    polB = {"kind": "key", "pk": sB["comp"]}
    txA, txB = h32("poc-d05-asealA-tx"), h32("poc-d05-asealB-tx")
    fx["chain"]["txs"][txA] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(polA)}}}
    fx["chain"]["txs"][txB] = {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(polB)}}}
    ahead, aproofs = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [
            {"alg": "bip340", "key": kA["xonly"], "label": "dev-A", "owner": "id/alice-acct-agent", "seal": {"script_policy": polA, "txid": txA, "vout": 0}},
            {"alg": "bip340", "key": kB["xonly"], "label": "dev-B", "owner": "id/alice-acct-agent", "seal": {"script_policy": polB, "txid": txB, "vout": 0}},
        ],
        salt_prefix="poc-d05",
    )
    ag_pol = fx["chain"]["names"]["id/alice-acct-agent"]["updates"][0]["owner_policy"]
    ag_reg = fx["chain"]["names"]["id/alice-acct-agent"]["registration"]
    man = rm.bind_sets_manifest(fx["chain"], "id/alice-acct-agent", ag_pol, ag_reg, auth_head=ahead)
    fx["bundle"]["manifests"] = {**fx["bundle"]["manifests"], sl.content_addr(man): man}
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": ag_pol, "registration": ag_reg}
    gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]
    g = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    gid = sl.object_id(gp)
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    fx["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(
        0x01, sl.signing_digest({"genesis": U.GENESIS_MAIN, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()
    ).hex()
    bundle_A = {**fx["bundle"], "grants": [g], "recipient_auth_proof": aproofs[0], "recipient_manifest": man}
    bundle_B = {**fx["bundle"], "grants": [g], "recipient_auth_proof": aproofs[1], "recipient_manifest": man}
    quotas = gp["capabilities"][0]["quotas"]
    open_p = {
        "executor": fx["invocation"]["payload"]["executor"], "exp": now0 + 300, "genesis": U.GENESIS_MAIN,
        "iat": now0 - 10, "network": "main", "nonce": h32("poc-d05-n1"), "op": "open",
        "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "quotas": quotas,
        "slot_binding": "slot:poc-d05", "type": "seallink-session-open/1",
    }
    so_open_A = sl.sign_envelope(open_p, [kA["sk"]])
    sid = sl.object_id(open_p)
    ext_p = {**open_p, "exp": now0 + 3000, "nonce": h32("poc-d05-n2"), "op": "extend", "session_id": sid}
    so_ext_B = sl.sign_envelope(ext_p, [kB["sk"]])
    ext2_p = {**open_p, "exp": now0 + 3000, "nonce": h32("poc-d05-n3"), "op": "extend", "session_id": sid}
    so_ext_B2 = sl.sign_envelope(ext2_p, [kB["sk"]])

    ctx = {"bundle": bundle_A, "executor_cfg": fx["executor_cfg"]}
    ch0 = fx["chain"]
    # Bob revokes compromised device B: mempool spend of B's AuthEntry seal (unconfirmed tx; mempool speed revocation)
    ch_revB = copy.deepcopy(ch0)
    spB = h32("poc-d05-revoke-B")
    ch_revB["txs"][txB]["outputs"]["0"]["spent_by_txid"] = spB
    ch_revB["txs"][spB] = {"inputs": [rm.make_policy_input(txB, 0, polB)], "outputs": {}}
    # Control: Bob instead revokes device A (the opener)
    ch_revA = copy.deepcopy(ch0)
    spA = h32("poc-d05-revoke-A")
    ch_revA["txs"][txA]["outputs"]["0"]["spent_by_txid"] = spA
    ch_revA["txs"][spA] = {"inputs": [rm.make_policy_input(txA, 0, polA)], "outputs": {}}
    return dict(
        fx=fx, g=g, gid=gid, bundle_A=bundle_A, bundle_B=bundle_B, so_open_A=so_open_A, so_ext_B=so_ext_B,
        so_ext_B2=so_ext_B2, sid=sid, ch0=norm(ch0, ctx), ch_revB=norm(ch_revB, ctx), ch_revA=norm(ch_revA, ctx),
        txA=txA, txB=txB,
    )


def bearer(v, j, F, tok, chain, mid):
    return v.verify_bearer_session(
        tok, "slot:poc-d05", sv.ChainView(chain), j, grant_env=F["g"],
        presented_manifests=F["fx"]["bundle"]["manifests"], action="mail/read", target="mailbox:id/alice:work",
        arguments={"folder": "Invoices", "message_id": mid}, actual_message_meta={"folder": "Invoices"},
        executor_cfg=F["fx"]["executor_cfg"],
    )


def scenario(F, revoke_chain_key):
    v = U.verifier(enabled_modules=["core", "bearer-sessions"])
    j = U.journal(v, {"journal_id": h32("poc-d05-j-" + revoke_chain_key)})
    T_A, T_B = h32("poc-d05-token-A"), h32("poc-d05-token-B-attacker")
    r_open = v.verify_session_open(F["so_open_A"], F["bundle_A"], sv.ChainView(F["ch0"]), j, F["fx"]["executor_cfg"], bearer_token=T_A)
    r_use_A0 = bearer(v, j, F, T_A, F["ch0"], "m0")
    r_ext_B = v.verify_session_open(F["so_ext_B"], F["bundle_B"], sv.ChainView(F["ch0"]), j, F["fx"]["executor_cfg"], bearer_token=T_B)
    st = j.sessions_by_id.get(F["sid"], {})
    r_use_B = bearer(v, j, F, T_B, F[revoke_chain_key], "m1")
    r_use_A1 = bearer(v, j, F, T_A, F[revoke_chain_key], "m2")
    return v, j, r_open, r_use_A0, r_ext_B, st, r_use_B, r_use_A1, T_A, T_B


F = build()

# --- Exploit: revoke the EXTENDER device B ---
v, j, r_open, r_use_A0, r_ext_B, st, r_use_B, r_use_A1, T_A, T_B = scenario(F, "ch_revB")
R.check("open by honest device A", (r_open.verdict, r_open.refusal_code), ("ADMIT", None))
R.check("bearer use with T_A before rotation", (r_use_A0.verdict, r_use_A0.refusal_code), ("ADMIT", None))
R.check("extend by device B rotating to attacker token T_B", (r_ext_B.verdict, r_ext_B.refusal_code), ("ADMIT", None))
R.check("session-state still pins opener_auth_seal = A.seal (extender seal never recorded)",
        (st.get("opener_auth_seal", {}).get("txid"), "B-seal-recorded" if F["txB"] in str(st) else "B-seal-absent"),
        (F["txA"], "B-seal-absent"))
R.check("EXPLOIT: after mempool spend of B's AuthEntry seal, bearer use with T_B is ADMITTED",
        (r_use_B.verdict, r_use_B.refusal_code), ("ADMIT", None))
R.check("honest device A's token T_A is retired (lock-out)", (r_use_A1.verdict, r_use_A1.refusal_code), ("REFUSE", "SESSION_INVALID"))
R.check("no SEAL_SPENT closure written for B's seal by the T_B use",
        any(e["kind"] == "closure" and F["txB"] in str(e["body"]) for e in j.entries), False)
# B cannot extend again AFTER its seal is spent (window = extend-before-revoke, bounded by exp <= now+3600)
r_ext_B2 = v.verify_session_open(F["so_ext_B2"], F["bundle_B"], sv.ChainView(F["ch_revB"]), j, F["fx"]["executor_cfg"], bearer_token=h32("poc-d05-tok-B2"))
R.check("B's post-revocation extend is refused (seal spent)", r_ext_B2.verdict, "REFUSE")
R.note(f"  (B post-revocation extend refusal code: {r_ext_B2.refusal_code}; T_B session exp = {st.get('exp')} = decision_now+{st.get('exp', 0) - F['fx']['chain']['now']}s)")

# --- Negative control: revoke the OPENER device A instead ---
_, _, r_open2, _, r_ext_B_2, _, r_use_B_ctl, _, _, _ = scenario(F, "ch_revA")
R.check("control: open/extend admitted again", (r_open2.verdict, r_ext_B_2.verdict), ("ADMIT", "ADMIT"))
R.check("NEGATIVE CONTROL: spending opener A's seal halts T_B", (r_use_B_ctl.verdict, r_use_B_ctl.refusal_code), ("REFUSE", "SESSION_INVALID"))

# Mitigation sanity: honest device A can still close S (recipient-signed close), which kills T_B
v3, j3, *_rest = scenario(F, "ch_revB")
close_p = {**F["so_open_A"]["payload"], "exp": F["fx"]["chain"]["now"] + 100, "nonce": h32("poc-d05-close"), "op": "close", "session_id": F["sid"]}
kA = kp("poc-d05-authA")
r_close = v3.verify_session_open(sl.sign_envelope(close_p, [kA["sk"]]), F["bundle_A"], sv.ChainView(F["ch_revB"]), j3, F["fx"]["executor_cfg"])
r_after_close = bearer(v3, j3, F, h32("poc-d05-token-B-attacker"), F["ch_revB"], "m9")
R.check("mitigation: explicit close signed by honest device A is admitted", (r_close.verdict, r_close.refusal_code), ("ADMIT", None))
R.check("mitigation: T_B refused after close", (r_after_close.verdict, r_after_close.refusal_code), ("REFUSE", "SESSION_INVALID"))

R.note("Spec: SPEC-06:187 'MUST preserve BOTH existing.opener_auth_seal AND existing.member_entry_seal unchanged (NEVER overwriting"
       " either seal with an extender's seal ...)' + 'optionally rotates bearer_token'; SPEC-06:189 per-use checks only"
       " opener_auth_seal/member_entry_seal. Code: tools/seallink_verifier.py:22005-22009 (extend keeps opener seal),"
       " :22633-22647 (per-use checks only opener_auth_seal/member_entry_seal).")
R.note("Mitigation available to the victim: an explicit op='close' (recipient device A or root issuer) kills T_B; bounded by exp <= extend.decision_now+3600.")
R.finish("CLASS I LOW CONFIRMED")
