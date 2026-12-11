#!/usr/bin/env python3
"""W-05 / X-04 — `min_presence` vs. a non-FIDO2 `sets.auth` key whose `presence` is omitted.

Expected Class III: the reference ranks an omitted presence as 0 everywhere
(tools/seallink_verifier.py:269-275 `_PRESENCE_RANK = {None: 0, "none": 0, "declared": 1, "up": 2, "uv": 3}`):
  * named recipient: `pres_ok_chk = req_min_pres is None or _PRESENCE_RANK.get(entry_pres, 0) >= _PRESENCE_RANK[req]`
    (tools/seallink_verifier.py:19410-19412) -> WIRE_SIGNATURE;
  * exact_name / member_class narrowing: `_PRESENCE_RANK.get(child.min_presence, 0) >= _PRESENCE_RANK.get(rule.min_presence, 0)`
    (tools/seallink_verifier.py:21124, :21129) -> GRANT_CHILD_WIDER.
Spec anchors: SPEC-01:105 (min_presence "requires the recipient's enrolled sets.auth key AND live assertion to satisfy
presence >= min_presence"; SPEC-01:103 non-FIDO2 AuthEntry MUST omit presence), SPEC-06:24/:145, SPEC-06:114-116,
schemas/grant.schema.json Recipient(name) description ("min_presence requires an authenticator-asserted fido2-* sets.auth key").

Each refusal is paired with a positive control that differs ONLY in the presence requirement.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl, sv, rm = U.H, U.sl, U.sv, U.rm
R = H.Result("W-05")

ED_SEED = sl.deterministic_ed25519_seed("d16-ssh-ed25519")      # same deterministic keys as build_draft16_suite
P256_SK = sl.deterministic_p256_privkey("d16-fido2-p256")
P256_PK = sl.p256_compressed_pubkey(P256_SK)

# ------------------------------------------------------------------ Case 1: named recipient, min_presence="uv", ssh-ed25519 key
c1 = H.case("d16-q5-name-recipient-min-presence-uv-unmet-by-ssh-refuse")
R.check("case1 published: name recipient min_presence=uv + ssh-ed25519 AuthEntry (presence omitted)", H.run(c1), ("REFUSE", "WIRE_SIGNATURE"))
R.check("case1 AuthEntry really omits presence (alg ssh-ed25519)",
        (c1["inputs"]["bundle"]["recipient_auth_proof"]["entry"].get("alg"), "presence" in c1["inputs"]["bundle"]["recipient_auth_proof"]["entry"]),
        ("ssh-ed25519", False))

# Control: identical fixture, grant re-signed WITHOUT min_presence -> must ADMIT (refusal above is purely the presence floor)
c1b = copy.deepcopy(c1)
inp = c1b["inputs"]
gp = inp["bundle"]["grants"][0]["payload"]
del gp["recipient"]["min_presence"]
g_env = sl.sign_envelope(gp, [rm._kp("alice-grant")["sk"]])
inp["bundle"]["grants"][0] = g_env
ip = inp["invocation"]["payload"]
U.set_issuance_opreturn(inp["chain"], ip["proof_path"][0]["issuance_txid"], g_env)
ip["proof_path"][0]["grant_id"] = sl.object_id(gp)
inp["invocation"] = sl.sign_envelope(ip, [ED_SEED], alg="ssh-ed25519")
R.check("case1 CONTROL same ssh-ed25519 signer, grant without min_presence", H.run(c1b), ("ADMIT", None))
R.check("case1 published FIDO2 uv positive control", H.run(H.case("d16-q5-contract-bound-name-recipient-fido2-uv-admit")), ("ADMIT", None))


# ------------------------------------------------------------------ Case 2: exact_name rule min_presence="up", child omits it
def d2(child_mp: str | None, tag: str) -> dict:
    """Replica of build_draft16_suite._d2_mono_fx(parent_mp='up') with a NAME child recipient (min_presence optional)."""
    fx = rm._delegation_fx()
    ag = fx["chain"]["names"]["id/alice-acct-agent"]
    ag_pol, ag_reg = ag["updates"][-1]["owner_policy"], ag["registration"]
    pp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    pp["delegate"]["groups"][0]["template"]["recipient_rule"] = {
        "min_presence": "up", "mode": "exact_name", "name": "id/alice-acct-agent", "owner_policy": ag_pol, "registration": ag_reg}
    p_e = sl.sign_envelope(pp, [fx["_keys"]["alice_gr"]["sk"]])
    fx["chain"]["txs"][fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]]["opreturn_hex"] = U.issuance_opreturn_hex(p_e)
    cp = copy.deepcopy(fx["bundle"]["grants"][1]["payload"])
    cp["parent"]["grant_id"] = sl.object_id(pp)
    cp["recipient"] = {"mode": "name", "name": "id/alice-acct-agent", "owner_policy": ag_pol, "registration": ag_reg}
    if child_mp is not None:
        cp["recipient"]["min_presence"] = child_mp
    c_e = sl.sign_envelope(cp, [fx["_del_k"]["sk"]])
    fx["chain"]["txs"][fx["invocation"]["payload"]["proof_path"][1]["issuance_txid"]]["opreturn_hex"] = U.issuance_opreturn_hex(c_e)
    fx["bundle"]["grants"] = [p_e, c_e]
    stx = rm._h32(f"{tag}-aseal")
    spol = {"kind": "key", "pk": rm._kp(f"{tag}-s")["comp"]}
    fx["chain"]["txs"][stx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(spol)}}}
    ah, aps = rm.make_salted_auth_set(
        "id/alice-acct-agent",
        [{"alg": "fido2-es256", "key": P256_PK, "label": "ag-up", "presence": "up", "rp_id": "seallink.local",
          "seal": {"script_policy": spol, "txid": stx, "vout": 0}}], salt_prefix=tag)
    fx["bundle"]["recipient_manifest"] = rm.bind_sets_manifest(fx["chain"], "id/alice-acct-agent", ag_pol, ag_reg, auth_head=ah)
    fx["bundle"]["recipient_auth_proof"] = aps[0]
    fx["executor_cfg"]["expected_rp_id"] = "seallink.local"
    ipp = copy.deepcopy(fx["invocation"]["payload"])
    ipp["proof_path"][0]["grant_id"] = sl.object_id(pp)
    ipp["proof_path"][1]["grant_id"] = sl.object_id(cp)
    fx["invocation"] = sl.sign_envelope(ipp, [P256_SK], alg="fido2-es256", rp_id="seallink.local", fido2_flags=0x01)
    return U.case("invocation", fx, module="webauthn-fido2", normalize=True)


R.check("case2 exact_name rule min_presence=up, child recipient OMITS min_presence", H.run(d2(None, "w05-omit")), ("REFUSE", "GRANT_CHILD_WIDER"))
R.check("case2 CONTROL child recipient min_presence=up (equal)", H.run(d2("up", "w05-eq")), ("ADMIT", None))
R.check("case2 published uv->up relaxation", H.run(H.case("d16-q8-child-min-presence-wider-than-parent-refuse")), ("REFUSE", "GRANT_CHILD_WIDER"))
R.check("case2 published member_class weak presence", H.run(H.case("d17-logic-delegation-member-class-weak-presence-refuse")), ("REFUSE", "GRANT_CHILD_WIDER"))
R.check("rank table: omitted == 0 < up", (sv._PRESENCE_RANK.get(None), sv._PRESENCE_RANK["up"]), (0, 2))

R.finish("CLASS III VERIFIED NO EXPLOIT")
