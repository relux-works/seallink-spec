#!/usr/bin/env python3
"""PoC — recipient.mode="name" (Q5) skips the universal origin/rebind/end gate on NON-contract grants.

seallink_verifier.py:8799 _verify_named_recipient_auth calls _verify_rebound_pin ONLY when the recipient name carries a
0x13 (`if r_nrec.get("_voluntary_rebinds")`, :8821) and never with enforce_origin_if_bound=True.  For contract-bound
grants the recipient is also a contract party, and verify_contract_assents -> verify_assent (:5827) runs the origin gate
there.  A NON-contract grant (e.g. mail/read) with recipient.mode="name" has no such second path: an origin-bound
recipient (history link.origin or a confirmed 0x0c binding in registered_bindings) is admitted with NO origin_bundle,
so an origin that was recovered away (0x0c), ENDED (SUBJECT_ENDED) or is a ward is never consulted.
Controls on the SAME invocation: marking the ROOT ISSUER origin-bound (:9368-9399) or a contract-bound recipient
(d16-q5 vector) refuses ORIGIN_UNVERIFIED.

Concrete abuse: Alice's B_1 is 0x0c-bound; its owner key is stolen; Alice recovers her origin to B_3 via 0x0c (the only
recourse — she can no longer author a 0x0b on B_1).  The thief keeps B_1 under the SAME owner_policy, publishes a
manifest whose sets.auth enrols his own key, and keeps exercising every non-contract grant pinned to recipient B_1.

usage: python3 -I poc_named_recipient_origin_gate_bypass.py <seallink-spec checkout>
"""
from __future__ import annotations

import copy
import json
import sys

ROOT = sys.argv[1]
sys.path.insert(0, ROOT + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402

RNAME = "id/alice-acct-agent"
FAKE_OID = "ab" * 32  # any origin id: the point is whether the gate is consulted at all

# ---- non-contract base fixture (mail/read), recipient switched to mode="name" + sets.auth bip340 entry
f = rm._base_invocation_fixture()
auth_sk = sl.deterministic_privkey("poc-named-rcpt-auth")
auth_x = sl.xonly_pubkey(auth_sk)
seal_pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc-named-rcpt-seal"))}
seal_tx = sl.sha256(b"poc-named-rcpt-seal-tx").hex()
f["chain"]["txs"][seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(seal_pol)[0].hex()}}}
ah, aps = rm.make_salted_auth_set(RNAME, [{"key": auth_x, "label": "thief-key", "seal": {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}}],
                                  salt_prefix="poc-named-rcpt")
r_reg = f["chain"]["names"][RNAME]["registration"]
r_pol = f["chain"]["names"][RNAME]["updates"][-1]["owner_policy"]
r_man = rm.bind_sets_manifest(f["chain"], RNAME, r_pol, r_reg, auth_head=ah)
gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
assert "contract_id" not in gp
gp["recipient"] = {"mode": "name", "name": RNAME, "owner_policy": r_pol, "registration": r_reg}
rm._reanchor_grant(f, gp)
f["invocation"] = sl.sign_envelope(copy.deepcopy(f["invocation"]["payload"]), [auth_sk])  # signed by the sets.auth key
f["bundle"]["recipient_manifest"] = r_man
f["bundle"]["recipient_auth_proof"] = aps[0]
iss = gp["issuer"]
print(f"grant: action={gp['capabilities'][0]['action']} contract_id={'contract_id' in gp} recipient=name:{RNAME} issuer={iss['name']}")


def run(mut=None) -> tuple:
    inp = copy.deepcopy(f)
    if mut:
        mut(inp)
    return bss.execute_security_case({"id": "poc", "inputs": inp, "module": "core", "runner": "invocation"})


def bind(pin):
    def _m(inp):
        inp["chain"].setdefault("registered_bindings", {})[sv._outpoint_key(pin["registration"])] = FAKE_OID
    return _m


def bind_link_origin(inp):
    """Same, but via a link.origin written in an owner-authored update of the recipient name (history detection)."""
    upd = inp["chain"]["names"][RNAME]["updates"][-1]
    p = sl.parse_name_output(bytes.fromhex(upd["output_script_hex"]))
    val = json.loads(p["value"])
    val.setdefault("link", {})["origin"] = FAKE_OID
    upd["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(p["trailing_script_pubkey"]), name=RNAME.encode(),
                                                     value=sl.jcs_encode(val)).hex()


_inp3 = copy.deepcopy(f)
bind_link_origin(_inp3)
_rec3, _e3 = sv.Tier1Verifier().resolve_name(RNAME, sv.ChainView(_inp3["chain"]), expected_owner_policy=r_pol, expected_registration=r_reg,
                                              allow_unresolved_voluntary_rebind=True)
print(f"diag: verifier's own history-based origin detection on case [3]: _historical_origin_id={(_rec3 or {}).get('_historical_origin_id')} err={_e3}")

r0 = run()
r1 = run(bind(gp["recipient"]))
r2 = run(bind_link_origin)
r3 = run(bind(iss))
print(f"[1] baseline non-contract named-recipient invocation              : {r0}")
print(f"[2] recipient registration origin-bound (registered_bindings)     : {r1}   <- gate never consulted")
print(f"[3] recipient carries link.origin in owner-authored history       : {r2}   <- gate never consulted")
print(f"[4] control: ROOT ISSUER registration origin-bound, same invocation: {r3}")

cases = {c["id"]: c for c in json.load(open(ROOT + "/vectors/security-conformance.json", encoding="utf-8"))["cases"]}
q5 = copy.deepcopy(cases["d16-q5-contract-bound-name-recipient-fido2-uv-admit"])
gid = q5["inputs"]["invocation"]["payload"]["proof_path"][0]["grant_id"]
q5g = next(g for g in q5["inputs"]["bundle"]["grants"] if sl.object_id(g["payload"]) == gid)
bind(q5g["payload"]["recipient"])(q5["inputs"])
print(f"[5] control: CONTRACT-bound named recipient origin-bound (d16-q5) : {bss.execute_security_case(q5)}  (caught only via party assent)")

ok = r0 == ("ADMIT", None) and r1 == ("ADMIT", None) and r2 == ("ADMIT", None) and r3 == ("REFUSE", "ORIGIN_UNVERIFIED")
print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT REPRODUCED'} — origin-bound named recipient admitted with zero origin verification")
