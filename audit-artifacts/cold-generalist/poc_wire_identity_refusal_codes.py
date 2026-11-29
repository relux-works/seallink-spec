#!/usr/bin/env python3
"""PoC: SPEC-03 identity/auth refusal-code contradictions (prose / schema / registry vs reference + vectors).

(1) Missing owner manifest on owner-command / device-signed statement.
    Prose spec/SPEC-03-identity-and-custody.md:177: "verify `owner_manifest` ... against the confirmed on-chain `m.h`
      manifest pin (`MANIFEST_MISMATCH` if missing or mismatched)".
    Code  tools/seallink_verifier.py:2886-2888 -> MANIFEST_UNAVAILABLE when missing.
    registry/refusal-codes.json: MANIFEST_UNAVAILABLE retryable=true, MANIFEST_MISMATCH retryable=false.
(2) Set-entry proof with a wrong number of steps.
    Schema schemas/manifest.schema.json $defs/AuthEntryProof / DeviceEntryProof: steps minItems = maxItems = 16;
      spec/SPEC-01-wire-and-crypto.md:208 "ANY JSON Schema validation error ... maps unconditionally to `WIRE_MEMBER`".
    Code  tools/seallink_verifier.py:2683-2690 validates only the generic common.schema.json SetEntryMerkleProof
      (16..34) and :2704-2710 maps a wrong length to the domain code -> 15 steps WIRE_MEMBER, but 17 steps
      AUTH_KEY_UNPINNED (auth) / MANIFEST_MISMATCH (devices; prose :177 says "`DEVICE_UNAUTHORIZED` otherwise").
(3) auth-upgrade whose rp_id differs from the provisional cell's rp_id.
    Prose spec/SPEC-03-identity-and-custody.md:168: "(preserving provisional `rp_id` and checking `expected_rp_id`
      when configured -> `AUTH_CHALLENGE_INVALID`)"; registry AUTH_CHALLENGE_INVALID = "... rp_id mismatch, ... or
      upgrade binding mismatch".
    Code  tools/seallink_verifier.py:3150-3155 -> AUTH_KEY_UNPINNED (also pinned by vector
      d16-b04-fido2-expected-provisional-rp-id-mismatch-refuse).
(4) expires_at == issued_at: auth-challenge -> AUTH_CHALLENGE_EXPIRED (tools/seallink_verifier.py:3003-3008) but
    auth-upgrade -> AUTH_CHALLENGE_INVALID (:3143), although spec/SPEC-03-identity-and-custody.md:168 calls the
    upgrade nonce/TTL handling "symmetric with `auth-challenge/1`" ("`TTL <= 120` refusing `AUTH_CHALLENGE_EXPIRED`").
(5) SL-WIRE-017 item 3 (spec/SPEC-01-wire-and-crypto.md:185): "`C.quotas` MUST NOT introduce a quota with an
    incompatible `window` counting mode" — the term is defined nowhere (prose/schemas/registry) and
    tools/seallink_verifier.py:8668-8678 implements no such check.
(6) Statement matrix "Foreign Verifier?" column (spec/SPEC-03-identity-and-custody.md:97,101,102): `config-section`
    = **NO**, `root-rotate` / `root-cancel` = "Own host only" (transport-binding etc. say "Yes (`link.grant`)").
    Code tools/seallink_verifier.py:8584-8638 consults is_foreign_service only on the device-proof branch, so a
    `link.grant`-signed config-section / root-rotate / root-cancel is ADMITTED with is_foreign_service=True
    (and the prose names no refusal code for that case).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

FIDO = ["core", "webauthn-fido2"]


def h32(s: str) -> str:
    return sl.sha256(("poc-idrc:" + s).encode()).hex()


def add_seal(chain: dict, label: str) -> dict:
    pol = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("poc-idrc:seal:" + label))}
    tx = h32("seal-tx:" + label)
    chain["txs"][tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(pol)}}}
    return {"script_policy": pol, "txid": tx, "vout": 0}


def main() -> int:
    ok_all = True
    codes = {c["code"]: c for c in __import__("json").loads((ROOT / "registry" / "refusal-codes.json").read_text())["codes"]}

    # ---------------------------------------------------------------- device fixture (owner-command / statement)
    fx = copy.deepcopy(rm._base_invocation_fixture())
    ch = fx["chain"]
    now = ch["now"]
    dev_sk = sl.deterministic_privkey("poc-idrc:dev")
    dev_pk = sl.xonly_pubkey(dev_sk)
    dhead, dproofs = rm.make_salted_device_set(
        "id/alice", [{"alg": "bip340", "ceiling": 1, "key": dev_pk, "label": "d1", "presence": "none", "seal": add_seal(ch, "d1")}])
    man = rm.bind_sets_manifest(ch, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], device_head=dhead,
                                extra_link={"grant": fx["_keys"]["alice_gr"]["xonly"]})
    cmd = sl.sign_envelope({
        "arguments": {"brief_sha256": h32("brief"), "run_id": "run-1"}, "command": "agent-dispatch", "exp": now + 300,
        "genesis": rm.GENESIS_MAIN, "iat": now, "level": 1, "network": "main", "nonce": h32("n1"), "owner": "id/alice",
        "target_executor": "id/station-a", "type": "seallink-owner-command/1"}, [dev_sk])
    issuer = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    stmt = sl.sign_envelope({
        "body_sha256": h32("body"), "genesis": rm.GENESIS_MAIN, "issuer": issuer, "network": "main", "not_after": now + 600,
        "not_before": now, "seq": 1, "statement_kind": "profile-section", "subject": {"section_kind": "org.seallink.profile/bio"},
        "type": "seallink-statement/1"}, [dev_sk])

    def oc(chain: dict, proof: dict | None, manifest: dict | None) -> str:
        res = sv.Tier1Verifier().verify_owner_command(
            cmd, proof, False, sv.ChainView(chain), owner_manifest=manifest,
            journal=sv.FencedJournal.from_dict({"journal_id": h32("j")}), expected_target_executor="id/station-a")
        return f"{res.verdict} {res.refusal_code}"

    ch_no_man = copy.deepcopy(ch)
    ch_no_man["manifests"] = {}
    print("(1) missing owner manifest     prose spec/SPEC-03-identity-and-custody.md:177: MANIFEST_MISMATCH if missing or mismatched")
    r_ctrl = oc(ch, dproofs[0], man)
    r_missing = oc(ch_no_man, dproofs[0], None)
    r_mismatch = oc(ch_no_man, dproofs[0], dict(man, seq=9))
    st_missing = sv.Tier1Verifier().verify_statement(stmt, sv.ChainView(ch_no_man), device_proof=dproofs[0])
    print(f"    owner-command, manifest presented and pinned (control) -> {r_ctrl}")
    print(f"    owner-command, manifest mismatched                     -> {r_mismatch}")
    print(f"    owner-command, manifest missing                        -> {r_missing}   prose: REFUSE MANIFEST_MISMATCH")
    print(f"    device-signed statement, manifest missing              -> {st_missing.verdict} {st_missing.refusal_code}   prose: REFUSE MANIFEST_MISMATCH")
    print(f"    registry retryable: MANIFEST_UNAVAILABLE={codes['MANIFEST_UNAVAILABLE']['retryable']} MANIFEST_MISMATCH={codes['MANIFEST_MISMATCH']['retryable']}")
    c1 = (r_ctrl == "ADMIT None" and r_mismatch == "REFUSE MANIFEST_MISMATCH" and r_missing == "REFUSE MANIFEST_UNAVAILABLE"
          and st_missing.refusal_code == "MANIFEST_UNAVAILABLE")
    ok_all &= c1

    # ---------------------------------------------------------------- (2) proof step counts
    def with_steps(proof: dict, n: int) -> dict:
        p = copy.deepcopy(proof)
        steps = p["proof"]["steps"]
        p["proof"]["steps"] = steps[:n] if n <= len(steps) else steps + [steps[0]] * (n - len(steps))
        return p

    fxa = copy.deepcopy(rm._base_invocation_fixture())
    cha = fxa["chain"]
    a_sk = sl.deterministic_privkey("poc-idrc:auth")
    a_pk = sl.xonly_pubkey(a_sk)
    ahead, aproofs = rm.make_salted_auth_set("id/alice", [{"alg": "bip340", "key": a_pk, "label": "k1", "seal": add_seal(cha, "a1")}])
    aman = rm.bind_sets_manifest(cha, "id/alice", fxa["_alice_owner_pol"], fxa["_alice_reg"], auth_head=ahead,
                                 extra_link={"grant": fxa["_keys"]["alice_gr"]["xonly"]})
    chal = sl.sign_envelope({
        "auth_alg": "bip340", "auth_pubkey": a_pk, "expires_at": now + 60, "genesis": rm.GENESIS_MAIN, "issued_at": now,
        "name": "id/alice", "network": "main", "nonce": h32("ac"), "service_id": "sso.example.org",
        "type": "seallink-auth-challenge/1"}, [a_sk])

    def ac(proof: dict) -> str:
        p = chal["payload"]
        j = sv.FencedJournal.from_dict({"auth_nonces": {p["nonce"]: {"expires_at": p["expires_at"], "issued_at": p["issued_at"],
                                                                      "service_id": "sso.example.org", "used": False}},
                                        "journal_id": h32("aj")})
        res = sv.Tier1Verifier().verify_auth_challenge(chal, sv.ChainView(cha), j, "sso.example.org",
                                                       {sl.content_addr(aman): aman}, auth_proof=proof)
        return f"{res.verdict} {res.refusal_code}"

    print("(2) set-entry proof step count   schema AuthEntryProof/DeviceEntryProof: exactly 16 -> Step 8 WIRE_MEMBER")
    schema_err = {n: sv.validate_against_schema("schemas/manifest.schema.json#/$defs/AuthEntryProof", with_steps(aproofs[0], n))
                  for n in (15, 16, 17)}
    a16, a15, a17 = ac(aproofs[0]), ac(with_steps(aproofs[0], 15)), ac(with_steps(aproofs[0], 17))
    d15, d17 = oc(ch, with_steps(dproofs[0], 15), man), oc(ch, with_steps(dproofs[0], 17), man)
    print(f"    schemas/manifest.schema.json#/$defs/AuthEntryProof verdict: 15={schema_err[15]} 16={schema_err[16]} 17={schema_err[17]}")
    print(f"    auth-challenge   16 steps -> {a16} | 15 steps -> {a15} | 17 steps -> {a17}   schema: REFUSE WIRE_MEMBER")
    print(f"    owner-command    15 steps -> {d15} | 17 steps -> {d17}   schema: REFUSE WIRE_MEMBER; prose :177: DEVICE_UNAUTHORIZED")
    c2 = (schema_err[15] == schema_err[17] == "WIRE_MEMBER" and schema_err[16] is None and a16 == "ADMIT None"
          and a15 == "REFUSE WIRE_MEMBER" and a17 == "REFUSE AUTH_KEY_UNPINNED"
          and d15 == "REFUSE WIRE_MEMBER" and d17 == "REFUSE MANIFEST_MISMATCH")
    ok_all &= c2

    # ---------------------------------------------------------------- (3) upgrade provisional rp_id mismatch
    fxf = copy.deepcopy(rm._base_invocation_fixture())
    chf = fxf["chain"]
    f_sk = sl.deterministic_p256_privkey("poc-idrc:passkey")
    f_pk = sl.p256_compressed_pubkey(f_sk)
    fhead, fproofs = rm.make_salted_auth_set(
        "id/alice", [{"alg": "fido2-es256", "key": f_pk, "label": "pk1", "presence": "up", "rp_id": "example.org", "seal": add_seal(chf, "f1")}])
    fman = rm.bind_sets_manifest(chf, "id/alice", fxf["_alice_owner_pol"], fxf["_alice_reg"], auth_head=fhead,
                                 extra_link={"grant": fxf["_keys"]["alice_gr"]["xonly"]})

    def upgrade(rp_id: str, ttl: int = 60, **kw) -> str:
        p = {"account_id": "acct-1", "auth_alg": "fido2-es256", "auth_pubkey": f_pk, "expires_at": now + ttl,
             "firstupdate_txid": fxf["_alice_reg"]["txid"], "genesis": rm.GENESIS_MAIN, "issued_at": now, "name": "id/alice",
             "network": "main", "nonce": h32(f"up:{rp_id}:{ttl}"), "rp_id": rp_id, "service_id": "sso.example.org",
             "type": "seallink-auth-upgrade/1"}
        env = sl.sign_envelope(p, [f_sk], alg="fido2-es256", rp_id=rp_id)
        j = sv.FencedJournal.from_dict({"auth_nonces": {p["nonce"]: {"expires_at": p["expires_at"], "issued_at": p["issued_at"],
                                                                      "service_id": "sso.example.org", "used": False}},
                                        "journal_id": h32("uj")})
        res = sv.Tier1Verifier(enabled_modules=FIDO).verify_auth_upgrade(
            env, "sso.example.org", f_pk, sv.ChainView(chf), j, {sl.content_addr(fman): fman},
            expected_provisional_auth_alg="fido2-es256", auth_proof=fproofs[0], **kw)
        return f"{res.verdict} {res.refusal_code}"

    print("(3) auth-upgrade rp_id != provisional rp_id   prose spec/SPEC-03-identity-and-custody.md:168 -> AUTH_CHALLENGE_INVALID")
    u_ctrl = upgrade("example.org", expected_provisional_rp_id="example.org")
    u_exp = upgrade("example.org", expected_provisional_rp_id="example.org", expected_rp_id="other.org")
    u_prov = upgrade("sso.example.org", expected_provisional_rp_id="example.org")
    print(f"    control (same rp_id)                                  -> {u_ctrl}")
    print(f"    control expected_rp_id mismatch                       -> {u_exp}")
    print(f"    upgrade rp_id=sso.example.org, provisional=example.org -> {u_prov}   prose/registry: REFUSE AUTH_CHALLENGE_INVALID")
    c3 = u_ctrl == "ADMIT None" and u_exp == "REFUSE AUTH_CHALLENGE_INVALID" and u_prov == "REFUSE AUTH_KEY_UNPINNED"
    ok_all &= c3

    # ---------------------------------------------------------------- (4) expires_at == issued_at asymmetry
    chal0 = sl.sign_envelope(dict(chal["payload"], expires_at=now, nonce=h32("ac0")), [a_sk])
    p0 = chal0["payload"]
    j0 = sv.FencedJournal.from_dict({"auth_nonces": {p0["nonce"]: {"expires_at": now, "issued_at": now, "service_id": "sso.example.org", "used": False}},
                                     "journal_id": h32("aj0")})
    r0 = sv.Tier1Verifier().verify_auth_challenge(chal0, sv.ChainView(cha), j0, "sso.example.org", {sl.content_addr(aman): aman}, auth_proof=aproofs[0])
    u0 = upgrade("example.org", ttl=0, expected_provisional_rp_id="example.org")
    print("(4) expires_at == issued_at      prose :168 'symmetric with auth-challenge/1'")
    print(f"    auth-challenge -> {r0.verdict} {r0.refusal_code} | auth-upgrade -> {u0}")
    c4 = r0.refusal_code == "AUTH_CHALLENGE_EXPIRED" and u0 == "REFUSE AUTH_CHALLENGE_INVALID"
    ok_all &= c4

    # ---------------------------------------------------------------- (5) undefined 'incompatible window counting mode'
    quota = {"kind": "seallink/count", "max": "10", "resource": "r", "unit": "calls", "window": "term"}
    parent = {"action": "com.example/do", "quotas": [quota], "target": "t"}
    child = {"action": "com.example/do", "quotas": [quota, dict(quota, window="seconds:1", max="18446744073709551615")], "target": "t"}
    narrows = sv.Tier1Verifier._capability_narrows(child, parent)
    occurrences = sum(p.read_text(encoding="utf-8").count("counting mode")
                      for d in ("spec", "profiles", "registry", "schemas") for p in (ROOT / d).glob("*") if p.is_file())
    print("(5) SL-WIRE-017 'incompatible window counting mode'  spec/SPEC-01-wire-and-crypto.md:185")
    print(f"    occurrences of 'counting mode' across spec/ profiles/ registry/ schemas/: {occurrences} (the rule itself; no definition)")
    print(f"    child adds (same kind/resource/unit, window=seconds:1) next to parent's window=term -> narrows={narrows}")
    c5 = occurrences == 1 and narrows is True
    ok_all &= c5

    # ---------------------------------------------------------------- (6) Foreign Verifier column for link.grant signer
    gr_sk = fx["_keys"]["alice_gr"]["sk"]
    base_p = {"genesis": rm.GENESIS_MAIN, "issuer": issuer, "network": "main", "not_after": now + 600, "not_before": now,
              "seq": 1, "type": "seallink-statement/1"}
    kinds = {
        "config-section": dict(base_p, statement_kind="config-section", body_sha256=h32("cfg"), subject={"host_id": "id/station-a", "section": "net"}),
        "root-rotate": dict(base_p, statement_kind="root-rotate",
                            subject={"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [sl.xonly_pubkey(sl.deterministic_privkey("poc-idrc:newroot"))]}}),
        "root-cancel": dict(base_p, statement_kind="root-cancel", subject={"host_id": "id/station-a", "override_id": h32("ovr")}),
    }
    print("(6) statement matrix 'Foreign Verifier?' = NO / Own host only   spec/SPEC-03-identity-and-custody.md:97,101,102")
    c6 = True
    for kind, payload in kinds.items():
        env = sl.sign_envelope(payload, [gr_sk])
        res = sv.Tier1Verifier().verify_statement(env, sv.ChainView(ch), is_foreign_service=True, owner_manifest=man)
        c6 &= res.verdict == "ADMIT"
        print(f"    {kind:15s} signed by link.grant, is_foreign_service=True -> {res.verdict} {res.refusal_code}   prose: not accepted by a foreign verifier (no code defined)")
    ok_all &= c6

    print()
    print(f"sub-results: (1)={c1} (2)={c2} (3)={c3} (4)={c4} (5)={c5} (6)={c6}")
    print("RESULT: CONFIRMED" if ok_all else "RESULT: NOT REPRODUCED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
