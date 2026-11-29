#!/usr/bin/env python3
"""
VERIFICATION HARNESS (no exploit found) — ward guardian approvals (`seallink-guardian-approval/1`,
`seen_signer_pks`; SPEC-01 §4.2 rule 5, SPEC-04 §3.1/§3.3) and SL-IDEN-003 role-key hygiene
(SPEC-03 §1.2), exercised through the real entrypoints `Tier1Verifier.verify_assent` and
`resolve_name` / `resolve_role_policy` / `resolve_manifest`.

(The one guardian defect found — refusal-code precedence of the shared-signer-key rule — is poc_08.)

G. Guardian approvals, 2-slot roster, `contract_assent` quorum = 2 of 2:
   * replay of one guardian's SignatureSet under another slot / another guardian name / another payload,
     slot swapping, revision relabelling, signer-chosen event_class downgrade: all refused;
   * overlapping threshold policies (guardian A = 1-of-2 [K1,K2], guardian B = 1-of-2 [K1,K3] pinned as
     `{"p": H}`): the holder of the shared key K1 alone can never satisfy two slots; substituting the
     pinned policy (subset / superset) is refused.
I. SL-IDEN-003: direct-key collisions, `64-hex` vs `{"p": H(1-of-1)}` collisions (incl. dormant pins,
   `nostr` string and NIP-05 forms, owner_policy x-coordinates), disclosed m-of-n policies overlapping
   other roles, manifest `role_policies` overlap, and `64-hex <-> {"p": H}` continuity (same policy:
   no closure; real rotation incl. K1 -> K2 -> K1: closure).

Exit code 0 == every expectation holds (VERIFIED — NO EXPLOIT FOUND).
"""

from __future__ import annotations

import copy
from typing import Any

from _common import Report, load_case, rm, run_case, sl, sv

R = Report("HARNESS  Guardian approvals (slot-bound digest, quorum, shared keys) + SL-IDEN-003")
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"audit-spec1-crypto:{label}".encode()).hex()


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"audit-spec1-crypto:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def pin(policy: dict[str, Any]) -> dict[str, str]:
    return {"p": sl.sha256(sl.jcs_encode(policy)).hex()}


def pol(m: int, *keys: dict[str, Any]) -> dict[str, Any]:
    return {"m": m, "pks": sorted(k["xonly"] for k in keys)}


# =================================================================================================== G
K1, K2, K3, KX = kp("g-k1"), kp("g-k2"), kp("g-k3"), kp("g-kx")


def ward_fixture(g1_link: Any, g1_signers: list[dict], g1_pks: list[dict] | None,
                 g2_link: Any, g2_signers: list[dict], g2_pks: list[dict] | None) -> dict[str, Any]:
    """Base ward origin (slot 1 = id/parent-a active) + slot 2 activated for id/parent-b (0x12), with caller-chosen
    on-chain `link.grant` values and guardian-assent signer sets for both guardians."""
    of = rm._base_origin_fixture()
    ch = of["chain"]
    ob = of["origin_bundle"]

    def sign(payload: dict, signers: list[dict], pks: list[dict] | None) -> dict:
        return sl.sign_envelope(payload, [k["sk"] for k in signers], policy_pks=[k["xonly"] for k in pks] if pks else None, m=1)

    # guardian 1: rewrite on-chain link.grant and re-sign its incoming guardian assent under the matching policy
    a_rec = ch["names"]["id/parent-a"]
    ch["names"]["id/parent-a"] = sv.make_name_history(
        "id/parent-a", a_rec["registration"], a_rec["updates"][-1]["owner_policy"], {"link": {"grant": g1_link}},
        first_height=748000, update_height=748600)
    ob["guardian_assents"][0] = sign(ob["guardian_assents"][0]["payload"], g1_signers, g1_pks)
    # guardian 2: initial activation of slot 2 (mirrors tools/build_draft16_suite.py §6.8)
    g2_own = rm._kp("o-g2-own")
    g2_seal = kp("g2-seal")
    g2_pin = {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g2_own["comp"]}, "registration": {"txid": rm._h32("g2-reg"), "vout": 0}}
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(of["_keys"]["disp"]["comp"], g2_seal["comp"])}
    rec_p = {
        "active_policy": act_pol, "active_vout": 0, "activation_mode": "initial", "genesis": GEN, "guardian": g2_pin,
        "issuer": ob["origin"]["payload"]["issuer"], "network": "main", "origin_id": of["_origin_id"],
        "prev_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "revision": 1, "slot": 2,
        "term": {"ceiling_height": 1750000, "mode": "calendar", "not_after_unix": of["_maj_unix"]}, "type": "seallink-guardian/1",
    }
    rec = sl.sign_envelope(rec_p, [of["_keys"]["reg_cred"]["sk"]])
    g2_assent = sign({
        "expires_at": 1795400000, "genesis": GEN, "issued_at": 1795220000, "network": "main", "nonce": h32("g2-assent"),
        "party_id": "slot-2", "party_name": "id/parent-b", "party_role": "guardian",
        "target_id": sl.object_id(rec_p), "target_type": "seallink-guardian/1", "type": "seallink-assent/1",
    }, g2_signers, g2_pks)
    init_tx = h32("g2-init-0x12")
    ch["names"]["id/parent-b"] = sv.make_name_history(
        "id/parent-b", g2_pin["registration"], g2_pin["owner_policy"], {"link": {"grant": g2_link}}, first_height=748000, update_height=748600)
    ch["txs"][rm._h32("os2-vac")]["outputs"]["0"]["spent_by_txid"] = init_tx
    ch["txs"][init_tx] = {"confirmed_height": 749020, "opreturn_hex": sl.encode_opreturn(0x12, sl.content_addr(rec)).hex(),
                          "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(act_pol)}}}
    ob["guardian_records"].append(rec)
    ob["guardian_assents"].append(g2_assent)
    ob["initial_guardian_disclosures"]["2"] = {"name_pin": g2_pin, "salt_hex": rm._h32("salt-g2")}
    return of


def ward_payload(of: dict[str, Any], nonce: str = "wa-1", event_class: str = "contract_assent", revision: int = 1) -> dict[str, Any]:
    return {
        "expires_at": 1795400000, "genesis": GEN,
        "guardian_context": {"event_class": event_class, "origin_id": of["_origin_id"], "revision": revision, "ward_name": "id/child-leo"},
        "issued_at": 1795220000, "network": "main", "nonce": h32(nonce), "party_id": "student-1", "party_name": "id/child-leo",
        "party_role": "student_ward", "target_id": sl.object_id(of["contract"]), "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }


def approvals(payload: dict, *items: tuple[int, str, list[dict], list[dict] | None]) -> dict[str, Any]:
    spec = []
    for slot, name, signers, pks in items:
        it: dict[str, Any] = {"guardian_name": name, "revision": payload["guardian_context"]["revision"], "signers": [k["sk"] for k in signers], "slot": slot}
        if pks:
            it["policy_pks"] = [k["xonly"] for k in pks]
            it["m"] = 1
        spec.append(it)
    return sl.sign_guardian_envelope(payload, spec)


def verify(of: dict[str, Any], assent: dict[str, Any]) -> tuple[str, str | None]:
    case = {"runner": "assent", "module": "core", "inputs": {
        "assent": assent, "chain": of["chain"], "contract": of["contract"], "origin_bundle": of["origin_bundle"],
        "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}}
    try:
        return run_case(copy.deepcopy(case))
    except Exception as exc:  # noqa: BLE001
        return ("EXCEPTION", f"{type(exc).__name__}: {exc}")


R.section("G1. Direct-key guardians (A: link.grant = K1, B: link.grant = K2), quorum 2 of 2")
of = ward_fixture(K1["xonly"], [K1], None, K2["xonly"], [K2], None)
P = ward_payload(of)
good = approvals(P, (1, "id/parent-a", [K1], None), (2, "id/parent-b", [K2], None))
res = verify(of, good)
R.check("control: both guardians approve -> ADMIT", res == ("ADMIT", None), str(res))
a1, a2 = good["guardian_approvals"]
res = verify(of, {"guardian_approvals": [a1], "payload": P})
R.check("only one slot approves -> GUARDIAN_QUORUM_UNMET", res == ("REFUSE", "GUARDIAN_QUORUM_UNMET"), str(res))
res = verify(of, {"guardian_approvals": [a1, {**a1, "slot": 2}], "payload": P})
R.check("slot-1 approval copied verbatim to slot 2 -> REFUSE", res[0] == "REFUSE", str(res))
res = verify(of, {"guardian_approvals": [a1, {**a1, "slot": 2, "guardian_name": "id/parent-b"}], "payload": P})
R.check("slot-1 SignatureSet replayed as guardian B / slot 2 -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = verify(of, {"guardian_approvals": [{**a2, "slot": 1}, {**a1, "slot": 2}], "payload": P})
R.check("slot numbers swapped between the two approvals -> REFUSE", res[0] == "REFUSE", str(res))
res = verify(of, {"guardian_approvals": [{**a1, "guardian_name": "id/parent-b"}, {**a2, "guardian_name": "id/parent-a"}], "payload": P})
R.check("guardian names swapped -> REFUSE", res[0] == "REFUSE", str(res))
res = verify(of, {"guardian_approvals": [a2, a1], "payload": P})
R.check("descending slot order -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = verify(of, {"guardian_approvals": [a1, a1, a2], "payload": P})
R.check("duplicate slot entry -> REFUSE", res[0] == "REFUSE", str(res))
P2 = ward_payload(of, nonce="wa-2")
res = verify(of, {"guardian_approvals": [a1, a2], "payload": P2})
R.check("approvals replayed onto another payload (different nonce) -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = verify(of, {"guardian_approvals": [{**a1, "revision": 2}, {**a2, "revision": 2}], "payload": P})
R.check("approval.revision relabelled 1 -> 2 -> GUARDIAN_QUORUM_UNMET", res == ("REFUSE", "GUARDIAN_QUORUM_UNMET"), str(res))
P_rev = ward_payload(of, revision=2)
res = verify(of, approvals(P_rev, (1, "id/parent-a", [K1], None), (2, "id/parent-b", [K2], None)))
R.check("freshly signed for a non-existent roster revision 2 -> GUARDIAN_QUORUM_UNMET", res == ("REFUSE", "GUARDIAN_QUORUM_UNMET"), str(res))
P_dg = ward_payload(of, event_class="routine_read")
res = verify(of, approvals(P_dg, (1, "id/parent-a", [K1], None), (2, "id/parent-b", [K2], None)))
R.check("signer-chosen event_class downgrade (routine_read) -> GUARDIAN_QUORUM_UNMET", res == ("REFUSE", "GUARDIAN_QUORUM_UNMET"), str(res))
res = verify(of, approvals(P, (1, "id/parent-a", [K1], None), (2, "id/parent-b", [K1], None)))
R.check("guardian A signs slot 2 with its own key (policy != B's link.grant) -> REFUSE (which code: see F-08 / poc_08)", res[0] == "REFUSE", str(res))
plain = sl.sign_envelope({k: v for k, v in P.items() if k != "guardian_context"}, [K1["sk"]])
res = verify(of, plain)
R.check("ward assent with plain `signatures` (no guardian_context) -> REFUSE", res[0] == "REFUSE", str(res))

R.section("G2. Overlapping threshold guardians: A = {p: H(1-of-2 [K1,K2])}, B = {p: H(1-of-2 [K1,K3])}")
polA, polB = pol(1, K1, K2), pol(1, K1, K3)
of_t = ward_fixture(pin(polA), [K2], [K1, K2], pin(polB), [K3], [K1, K3])
Pt = ward_payload(of_t, nonce="wt-1")
A_ = (1, "id/parent-a")
B_ = (2, "id/parent-b")
res = verify(of_t, approvals(Pt, (*A_, [K2], [K1, K2]), (*B_, [K3], [K1, K3])))
R.check("control: K2 signs slot A, K3 signs slot B -> ADMIT", res == ("ADMIT", None), str(res))
res = verify(of_t, approvals(Pt, (*A_, [K1], [K1, K2]), (*B_, [K3], [K1, K3])))
R.check("control: shared key K1 used once (slot A) + K3 -> ADMIT", res == ("ADMIT", None), str(res))
res = verify(of_t, approvals(Pt, (*A_, [K1], [K1, K2]), (*B_, [K1], [K1, K3])))
R.check("holder of ONLY the shared key K1 signs both slots -> REFUSE GUARDIAN_INACTIVE", res == ("REFUSE", "GUARDIAN_INACTIVE"), str(res))
res = verify(of_t, approvals(Pt, (*A_, [K1, K2], [K1, K2]), (*B_, [K1], [K1, K3])))
R.check("K1 appears in slot A (with K2) and again alone in slot B -> REFUSE GUARDIAN_INACTIVE", res == ("REFUSE", "GUARDIAN_INACTIVE"), str(res))
res = verify(of_t, approvals(Pt, (*A_, [K2], [K1, K2]), (*B_, [K1], None)))
R.check("slot B presents a 1-of-1 [K1] policy instead of the pinned 1-of-2 -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = verify(of_t, approvals(Pt, (*A_, [K2], [K1, K2, KX]), (*B_, [K3], [K1, K3])))
R.check("slot A presents a superset policy [K1,K2,Kx] -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = verify(of_t, approvals(Pt, (*A_, [KX], [K1, K2, KX]), (*B_, [K3], [K1, K3])))
R.check("outsider key Kx smuggled into slot A's presented policy -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))

# =================================================================================================== I
R.section("I1. SL-IDEN-003 on the name value (resolve_name)")
fx = rm._base_invocation_fixture()
OWN = fx["_alice_owner_pol"]
REG = fx["_alice_reg"]
own_x = OWN["pk"][2:]
Kg, Kc, Kn, Ka, Kb, Kr = kp("i-grant"), kp("i-cred"), kp("i-nostr"), kp("i-a"), kp("i-b"), kp("i-rel")


def resolve(value: dict[str, Any], *, extra: list[dict] | None = None, **inp: Any) -> tuple[str, str | None]:
    chain = copy.deepcopy(fx["chain"])
    ups = [{"confirmed_height": h, "txid": h32(f"upd-{h}-{i}"), "value": v} for i, (h, v) in enumerate(extra or [])]
    chain["names"]["id/alice"] = sv.make_name_history("id/alice", REG, OWN, value, first_height=748000, update_height=749000, extra_updates=ups or None)
    for man in inp.pop("manifest_objs", []):
        chain.setdefault("manifests", {})[sl.content_addr(man)] = man
    case = {"runner": "name_resolve", "module": "core", "inputs": {"chain": chain, "name": "id/alice", **inp}}
    try:
        return run_case(case)
    except Exception as exc:  # noqa: BLE001
        return ("EXCEPTION", f"{type(exc).__name__}: {exc}")


INV = ("REFUSE", "NAME_VALUE_INVALID")
one = lambda k: pin(pol(1, k))  # noqa: E731
res = resolve({"link": {"cred": Kc["xonly"], "grant": Kg["xonly"], "notary": pin(pol(2, Ka, Kb))}, "nostr": Kn["xonly"]})
R.check("control: four disjoint roles + nostr -> ADMIT", res == ("ADMIT", None), str(res))
R.check("grant and cred share a direct key", resolve({"link": {"cred": Kg["xonly"], "grant": Kg["xonly"]}}) == INV)
R.check("cred = {p: H(1-of-1 [K_grant])} beside direct grant = K_grant", resolve({"link": {"cred": one(Kg), "grant": Kg["xonly"]}}) == INV)
R.check("two roles pin the same policy hash", resolve({"link": {"cred": pin(pol(2, Ka, Kb)), "grant": pin(pol(2, Ka, Kb))}}) == INV)
R.check("nostr (string) equals a role key", resolve({"link": {"grant": Kg["xonly"]}, "nostr": Kg["xonly"]}) == INV)
R.check("nostr (NIP-05 names._) equals a role key", resolve({"link": {"grant": Kg["xonly"]}, "nostr": {"names": {"_": Kg["xonly"]}}}) == INV)
R.check("dormant release = {p: H(1-of-1 [K_nostr])}", resolve({"link": {"release": one(Kn)}, "nostr": Kn["xonly"]}) == INV)
R.check("role key equals owner_policy x-coordinate", resolve({"link": {"grant": own_x}}) == INV)
R.check("dormant pin of the owner key: notary = {p: H(1-of-1 [owner_x])}", resolve({"link": {"notary": {"p": sl.sha256(sl.jcs_encode({"m": 1, "pks": [own_x]})).hex()}}}) == INV)
R.check("nostr equals owner_policy x-coordinate", resolve({"nostr": own_x}) == INV)

R.section("I2. Disclosed m-of-n role policy (resolve_role_policy) and manifest.role_policies (resolve_manifest)")
p_ok = pol(2, Ka, Kb)
res = resolve({"link": {"cred": Kc["xonly"], "grant": pin(p_ok)}}, check_role="grant", presented_role_policy=p_ok)
R.check("control: disclosed 2-of-2 policy matching the pin, disjoint from other roles -> ADMIT", res == ("ADMIT", None), str(res))
res = resolve({"link": {"cred": Kc["xonly"], "grant": pin(p_ok)}}, check_role="grant", presented_role_policy=pol(1, Ka, Kb))
R.check("presented policy does not hash to the pin -> WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = resolve({"link": {"cred": Kc["xonly"], "grant": pin(p_ok)}}, check_role="grant")
R.check("pin without a presented policy -> WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
p_c = pol(1, Kc, Ka)
R.check("disclosed grant policy contains the direct cred key", resolve({"link": {"cred": Kc["xonly"], "grant": pin(p_c)}}, check_role="grant", presented_role_policy=p_c) == INV)
p_o = {"m": 1, "pks": sorted([own_x, Ka["xonly"]])}
R.check("disclosed grant policy contains the owner key", resolve({"link": {"grant": pin(p_o)}}, check_role="grant", presented_role_policy=p_o) == INV)
p_n = pol(1, Kn, Ka)
R.check("disclosed grant policy contains the nostr key", resolve({"link": {"grant": pin(p_n)}, "nostr": Kn["xonly"]}, check_role="grant", presented_role_policy=p_n) == INV)
p_d = pol(1, Ka, Kb)
R.check("disclosed grant policy contains a key whose 1-of-1 hash is another role's dormant pin",
        resolve({"link": {"grant": pin(p_d), "notary": one(Ka)}}, check_role="grant", presented_role_policy=p_d) == INV)
pg, pc = pol(1, K1, K2), pol(1, K1, K3)
man = {"network": "main", "owner": "id/alice", "role_policies": {"cred": pc, "grant": pg}, "seq": 1, "type": "seallink-manifest/1"}
val = {"link": {"cred": pin(pc), "grant": pin(pg)}, "m": {"h": sl.content_addr(man), "s": 1}}
res = resolve(val, check_manifest=True, manifest_objs=[man])
R.check("manifest.role_policies discloses overlapping grant/cred threshold policies (shared K1) -> NAME_VALUE_INVALID", res == INV, str(res))
man_ok = {"network": "main", "owner": "id/alice", "role_policies": {"cred": pol(1, K3, KX), "grant": pg}, "seq": 1, "type": "seallink-manifest/1"}
val_ok = {"link": {"cred": pin(pol(1, K3, KX)), "grant": pin(pg)}, "m": {"h": sl.content_addr(man_ok), "s": 1}}
res = resolve(val_ok, check_manifest=True, manifest_objs=[man_ok])
R.check("control: disjoint disclosed threshold policies -> ADMIT", res == ("ADMIT", None), str(res))
for cid in ("d16-h09-dormant-role-pin-collision-in-sets-auth-refuse", "d16-mut-set-entry-auth-collides-dormant-pin-refuse"):
    res = run_case(load_case(cid))
    R.check(f"published: {cid}", res == INV, str(res))

R.section("I3. 64-hex <-> {p: H} continuity (SL-IDEN-003 / SL-IDEN-004), grant issued at recent_block height 749990")
K, K_2 = Kg, Kr
one_k = {"m": 1, "pks": [K["xonly"]]}
CHG = ("REFUSE", "NAME_ROLE_CHANGED")
res = resolve({"link": {"grant": K["xonly"]}}, extra=[(750002, {"link": {"grant": one(K)}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("K -> {p: H(1-of-1 [K])} repack after issuance -> still ADMIT (same canonical policy)", res == ("ADMIT", None), str(res))
res = resolve({"link": {"grant": one(K)}}, extra=[(750002, {"link": {"grant": K["xonly"]}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("{p: H(1-of-1 [K])} -> K repack after issuance -> still ADMIT", res == ("ADMIT", None), str(res))
res = resolve({"link": {"grant": K["xonly"]}}, extra=[(750002, {"link": {"grant": K_2["xonly"]}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("K -> K2 rotation -> grant under K refused", res[0] == "REFUSE", str(res))
rot = [(750002, {"link": {"grant": K_2["xonly"]}}), (750004, {"link": {"grant": K["xonly"]}})]
res = resolve({"link": {"grant": K["xonly"]}}, extra=rot, check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("K -> K2 -> K round trip: grant issued BEFORE the rotation -> NAME_ROLE_CHANGED", res == CHG, str(res))
res = resolve({"link": {"grant": K["xonly"]}}, extra=rot, check_role="grant", presented_role_policy=one_k, recent_block_height=750005)
R.check("K -> K2 -> K round trip: grant issued AFTER the return -> ADMIT", res == ("ADMIT", None), str(res))
widened = pol(1, K, K_2)
res = resolve({"link": {"grant": one(K)}}, extra=[(750002, {"link": {"grant": pin(widened)}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("{p: H(1-of-1 [K])} -> {p: H(1-of-2 [K,K2])}: old 1-of-1 policy no longer accepted", res[0] == "REFUSE", str(res))
res = resolve({"link": {"grant": one(K)}}, extra=[(750002, {"link": {"grant": pin(widened)}})], check_role="grant", presented_role_policy=widened, recent_block_height=749990)
R.check("... and the widened policy is refused for a pre-change grant (NAME_ROLE_CHANGED)", res == CHG, str(res))
res = resolve({"link": {"grant": K["xonly"]}}, extra=[(750002, {"link": {"cred": Kc["xonly"]}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("link.grant removed after issuance -> NAME_ROLE_CHANGED", res == CHG, str(res))
res = resolve({"link": {"grant": K["xonly"]}}, extra=[(750002, {"link": {"grant": K["xonly"], "notary": Kc["xonly"]}})], check_role="grant", presented_role_policy=one_k, recent_block_height=749990)
R.check("unrelated role (notary) added after issuance -> grant role untouched, ADMIT", res == ("ADMIT", None), str(res))

R.finish(
    "VERIFIED — NO EXPLOIT FOUND in guardian approval binding / quorum counting or SL-IDEN-003 enforcement.",
    "UNEXPECTED — at least one guardian / SL-IDEN-003 expectation failed (inspect the unchecked lines above).",
)
