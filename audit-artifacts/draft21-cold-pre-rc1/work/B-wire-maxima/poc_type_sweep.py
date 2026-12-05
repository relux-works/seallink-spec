#!/usr/bin/env python3
"""PoC (slice B): per-type protocol-forced maxima vs registry/object-types.json max_bytes.

For each registered type whose maximum is driven by protocol-forced structure (signature sets up to
32-of-32, RoleIssuerPin / NamePin of OTHER actors, ScriptPolicy/BranchKeySpec maxima, Namecoin
NameStr <= 255, guardian slots <= 8, contract parties <= 32, ...), build a schema-valid instance in
which every forced element is at its legal maximum and author-chosen free text is minimal, then
measure Restricted-JCS bytes.  Also reports the member-entry absolute schema maximum.

Free text (labels, roles, reasons, resource strings) is author-controlled and shortenable, so it is
kept minimal: a type is flagged only if its FORCED content cannot fit.

RESULT: CONFIRMED iff at least one registered type has a legal, protocol-forced maximal instance
larger than its registered max_bytes (or a published per-type figure is contradicted).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import (Prof, schema_errors, size, log_checkpoint, log_revocation, log_reinstatement,
                     issuer_pin, signature_set, threshold_policy, multisig_policy, compressed, xonly,
                     hex64, hexn, name_str, outpoint, write_json, result, OBJECT_TYPES, WORKDIR)

NET = "main"          # Namecoin binding profile network ids: 'main' | 'regtest'
NET64 = "a" + "b" * 30 + ":" + "c" * 32  # schema-max qualified network (64 chars, 31-char slug)
assert len(NET64) == 64
P = Prof()            # operator/issuer max pins: name 255, owner 15-of-15, role 32-of-32, seal 15-of-15


def name_pin(tag, n=255):
    return {"name": name_str(n, tag), "registration": outpoint(tag + "-reg", 111111),
            "owner_policy": multisig_policy(tag + "-own", 15)}


def branch_key_spec(tag):
    return {"m": 5, "pks": sorted(compressed(tag, i) for i in range(5))}


def both_of_2(tag):
    """SPEC-04/SPEC-01 Step 10: origin seals, roster seals, new_vacant and recovery policies MUST compile to
    both_of_2(disposer_pk, arbiter_pk); BranchKeySpec max = 5-key multisig."""
    return {"kind": "branch", "template": "both_of_2",
            "keys": {"a": branch_key_spec(tag + "-disp"), "b": branch_key_spec(tag + "-arb")}}


def either_of_2_guardian(tag):
    """SPEC-04 SL-ORIG-016(3): active_policy MUST compile to either_of_2(guardian_seal_pk, disposer_pk)."""
    return {"kind": "branch", "template": "either_of_2",
            "keys": {"a": compressed(tag + "-gsk", 0), "b": branch_key_spec(tag + "-disp")}}


def guardian_slot_pending(tag):
    """SPEC-04 SL-ORIG-016(3): pending_policy MUST compile to guardian_slot_pending(disposer, challenger, guardian)."""
    return {"kind": "branch", "template": "guardian_slot_pending",
            "keys": {"disposer": branch_key_spec(tag + "-disp"), "challenger": branch_key_spec(tag + "-chal"),
                     "guardian": compressed(tag + "-gsk", 0)}, "delay_blocks": 65535}


def seal_b2(tag):
    return {"txid": hex64("seal", tag), "vout": 111111, "script_policy": both_of_2(tag)}


def seal(tag):
    return {"txid": hex64("seal", tag), "vout": 111111, "script_policy": multisig_policy(tag, 15)}


def quorums():
    q = {"num": 8, "den": 8, "min": 8}
    return {"routine_read": dict(q), "effect_grant": dict(q), "contract_assent": dict(q), "custody_change": dict(q)}


def member_entry(network=NET, vout=111111):
    return {"type": "seallink-member-entry/1", "network": network, "owner": name_str(255, "org"),
            "salt": hex64("salt"), "name": name_str(255, "member"),
            "registration": outpoint("mreg", vout), "owner_policy": multisig_policy("m-own", 15),
            "roles": sorted(("r%02d" % i) + "x" * 61 for i in range(16)),
            "seal": {"txid": hex64("mseal"), "vout": vout, "script_policy": multisig_policy("m-seal", 15)}}


def auth_entry():
    return {"type": "seallink-auth-entry/1", "network": NET, "owner": name_str(255, "owner"),
            "salt": hex64("salt"), "label": "l" * 64, "alg": "fido2-es256", "key": compressed("fido", 0),
            "rp_id": ("a" * 61 + ".") * 4 + "com", "presence": "uv", "seal": seal("auth")}


def device_entry():
    e = auth_entry()
    e["type"] = "seallink-device-entry/1"
    e["ceiling"] = 2
    return e


def name_binding(mode):
    b = {"type": "seallink-name-binding/1", "network": NET, "genesis": hex64("genesis"),
         "origin_id": hex64("origin"), "name": name_str(255, "ward"), "registration": outpoint("nbreg", 111111),
         "owner_policy": multisig_policy("nb-own", 15)}
    if mode == "initial":
        b.update({"seq": 1, "binding_mode": "initial"})
    elif mode == "recovery":
        b.update({"seq": 999999, "binding_mode": "recovery", "supersedes_binding_id": hex64("sup"),
                  "next_recovery_vout": 111111, "next_recovery_policy": both_of_2("nrp")})
    else:
        b.update({"seq": 999999, "binding_mode": "voluntary", "supersedes_binding_id": hex64("sup"),
                  "consent_outpoint": outpoint("consent", 111111), "delay_blocks": 525600})
    return b


def credential_break():
    return {"type": "seallink-credential-break/1", "genesis": hex64("genesis"),
            "issuer": {"name": name_str(255, "iss"), "registration": outpoint("ireg", 111111)},
            "role": "release", "compromised_policy": threshold_policy("cp", 32),
            "name_input": outpoint("ni", 111111), "h_c": 9999999}


def end_record():
    return {"payload": {"type": "seallink-end/1", "network": NET, "genesis": hex64("genesis"),
                        "origin_id": hex64("origin"), "issuer": issuer_pin(P, "end-auth"),
                        "status_prev_outpoint": outpoint("spo", 111111), "reason": "dematerialization",
                        "basis_sha256": hex64("basis"), "issued_at": 4102444800},
            "signatures": signature_set("end-auth", 32)}


def capacity_record():
    return {"payload": {"type": "seallink-capacity/1", "network": NET, "genesis": hex64("genesis"),
                        "origin_id": hex64("origin"), "issuer": issuer_pin(P, "cap-auth"),
                        "status_prev_outpoint": outpoint("spo", 111111), "next_status_vout": 111111,
                        "next_status_policy": multisig_policy("nsp", 15),
                        "subject_new_owner_policy": multisig_policy("snop", 15),
                        "basis_sha256": hex64("basis"), "issued_at": 4102444800},
            "signatures": signature_set("cap-auth", 32)}


def guardian_record(mode):
    pl = {"type": "seallink-guardian/1", "network": NET, "genesis": hex64("genesis"), "activation_mode": mode,
          "origin_id": hex64("origin"), "issuer": issuer_pin(P, "g-iss"), "slot": 8,
          "guardian": name_pin("guardian"), "prev_outpoint": outpoint("gpo", 111111),
          "active_policy": either_of_2_guardian("gap"),
          "term": {"mode": "calendar", "not_after_unix": 4102444800, "ceiling_height": 9999999}}
    if mode == "initial":
        pl.update({"revision": 1, "active_vout": 111111})
    else:
        pl.update({"revision": 999999, "pending_vout": 111111, "pending_policy": guardian_slot_pending("gpp"),
                   "effective_delay_blocks": 65535})
    return {"payload": pl, "signatures": signature_set("g-iss", 32)}


def guardian_roster():
    slots = [{"slot": i + 1, "action": "new_vacant", "new_vacant_vout": 111111 + i,
              "new_vacant_policy": both_of_2(f"nv{i}")} for i in range(8)]
    pl = {"type": "seallink-guardian-roster/1", "network": NET, "genesis": hex64("genesis"),
          "origin_id": hex64("origin"), "issuer": issuer_pin(P, "r-iss"), "prev_revision": 999998,
          "revision": 999999, "revision_size": 8, "disposer_pk": branch_key_spec("disp"),
          "arbiter_pk": branch_key_spec("arb"), "challenger_pk": branch_key_spec("chal"),
          "prev_roster_outpoint": outpoint("pro", 111111), "next_roster_vout": 111111,
          "next_roster_policy": both_of_2("nrp"), "effective_delay_blocks": 65535,
          "quorums": quorums(), "slots": slots}
    return {"payload": pl, "signatures": signature_set("r-iss", 32)}


def verdict():
    return {"payload": {"type": "seallink-verdict/1", "network": NET, "genesis": hex64("genesis"),
                        "grant_id": hex64("g"), "contract_id": hex64("c"), "rules_sha256": hex64("r"),
                        "violated_rule": "v", "request_salted_sha256": hex64("rq"),
                        "response_salted_sha256": hex64("rs"), "ordinal": 999999, "prev_verdict_id": hex64("pv"),
                        "tip_height": 9999999},
            "signatures": signature_set("arbiter", 32)}


def contract(nparties, maxpins=True, policy_n=32, minimal_ids=False):
    parties = []
    for i in range(nparties):
        pid = ("p%02d" % i) if minimal_ids else ("p%02d" % i) + "x" * 61
        pty = {"party_id": pid, "role": "r",
               "signing_policy": threshold_policy(f"party{i}", policy_n)}
        if maxpins:
            pty["name_pin"] = name_pin(f"party{i}")
        parties.append(pty)
    return {"type": "seallink-contract/1", "network": NET, "genesis": hex64("genesis"), "profile": "p",
            "contract_salt": hex64("salt"), "parties": parties,
            "window": {"not_before_height": 1, "not_after_height": 9999999, "not_after_unix": 4102444800},
            "clause_commitments": [hex64("clause")],
            "arbiter_signing_policy": threshold_policy("arb", policy_n),
            "seal": seal("contract"), "framework_id": hex64("fw"), "config_sha256": hex64("cfg")}


def origin(n_identity_commitments=0):
    claims = {"intended_name": name_str(255, "ward"), "intended_owner_policy": multisig_policy("iop", 15),
              "majority_commitment": hex64("maj"), "config_sha256": hex64("cfg")}
    if n_identity_commitments:
        claims["identity_commitments"] = {("k%02d" % i) + "x" * 61: hex64("ic", i) for i in range(n_identity_commitments)}
    pl = {"type": "seallink-origin/1", "network": NET, "genesis": hex64("genesis"), "origin_class": "person",
          "issuer": issuer_pin(P, "o-iss"), "request_sha256": hex64("req"), "subject_initial_key": xonly("sik", 0),
          "binding_seal": seal_b2("bind"), "status_seal": seal_b2("stat"), "claims": claims,
          "guardian_policy": {"revision": 1, "revision_size": 8, "disposer_pk": branch_key_spec("disp"),
                              "arbiter_pk": branch_key_spec("arb"), "challenger_pk": branch_key_spec("chal"),
                              "roster_seal": seal_b2("roster"), "appointment_delay_blocks": 65535, "quorums": quorums(),
                              "slots": [{"slot": i + 1, "initial_guardian_commitment": hex64("igc", i),
                                         "vacant_utxo": outpoint(f"vac{i}", 111111)} for i in range(8)]},
          "capacity_authority": name_pin("capauth"), "end_authority": name_pin("endauth"),
          "name_recovery": {"mode": "dual_party_delayed", "disposer_pk": branch_key_spec("rdisp"),
                            "arbiter_pk": branch_key_spec("rarb"), "delay_blocks": 525600,
                            "recovery_seal": seal_b2("rec")}}
    return {"payload": pl, "signatures": signature_set("o-iss", 32)}


def fido2_sigset(n, origin_host_len, chrome_extra):
    """DeviceSignatureSet for n fido2-es256 signers; honest authenticatorData (37 B, no extensions) and a
    browser clientDataJSON with origin https://<host> (host length origin_host_len)."""
    host = ("h" * 62 + ".") * 8
    host = (host[: origin_host_len - 4] + ".com") if origin_host_len > 4 else "a.co"
    host = host.replace("..", ".a")
    rp = host
    cd = '{"type":"webauthn.get","challenge":"' + "A" * 43 + '","origin":"https://' + host + '","crossOrigin":false'
    if chrome_extra:
        cd += ',"other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"'
    cd += "}"
    pks = sorted(compressed("fido-signer", i) for i in range(n))
    sigs = [{"authenticator_data_hex": hexn("ad", 74), "client_data_hex": cd.encode().hex(), "pk": pk,
             "sig": hexn("s%d" % i, 128)} for i, pk in enumerate(pks)]
    return {"policy": {"alg": "fido2-es256", "m": n, "pks": pks, "rp_id": rp[:253]}, "sigs": sigs}, len(cd)


def main():
    rows = []

    def add(t, obj, note, target=None):
        errs = schema_errors(obj, type_str=None if target else t, target=target) if target else schema_errors(obj, t)
        n = size(obj)
        cap = OBJECT_TYPES[t]["max_bytes"] if t in OBJECT_TYPES else None
        rows.append({"type": t, "variant": note, "bytes": n, "max_bytes": cap,
                     "fits": (n <= cap) if cap else None, "headroom": (cap - n) if cap else None,
                     "schema_valid": not errs, "schema_errors": errs[:3]})

    add("seallink-member-entry/1", member_entry(), "Namecoin network 'main', 2x255 names, 15-of-15 owner+seal, 16x64-char roles")
    add("seallink-member-entry/1", member_entry(NET64, 4294967295), "absolute schema max (64-char qualified network, vout 2^32-1)")
    add("seallink-auth-entry/1", auth_entry(), "fido2-es256 + 253-char rp_id, 15-of-15 seal, 64-char label")
    add("seallink-device-entry/1", device_entry(), "as auth-entry + ceiling")
    for m in ("initial", "recovery", "voluntary"):
        add("seallink-name-binding/1", name_binding(m), m + ": 255-char name, 15-of-15 owner_policy (+ both_of_2 next_recovery_policy)")
    add("seallink-credential-break/1", credential_break(), "32-key compromised_policy, 255-char name")
    add("seallink-end/1", end_record(), "issuer max RoleIssuerPin, 32-of-32")
    add("seallink-capacity/1", capacity_record(), "issuer max pin, 2x15-of-15 policies, 32-of-32")
    add("seallink-guardian/1", guardian_record("initial"), "initial: issuer max pin, guardian NamePin max, active either_of_2(key,5-key), 32-of-32")
    add("seallink-guardian/1", guardian_record("appointed"), "appointed: + pending_policy guardian_slot_pending(5-key,5-key,key), active either_of_2 (SPEC-04 SL-ORIG-016(3))")
    add("seallink-guardian-roster/1", guardian_roster(), "8 new_vacant slots both_of_2(5-key,5-key), 3x5-key BranchKeySpec, 32-of-32")
    add("seallink-verdict/1", verdict(), "32-of-32 arbiter, 1-char violated_rule")
    add("seallink-log-checkpoint/1", log_checkpoint(P, "x", terminal=False), "non-terminal, max pins, 15-of-15 next_log_policy")
    add("seallink-log-checkpoint/1", log_checkpoint(P, "x", terminal=True), "terminal handover, max pins")
    add("seallink-log-revocation/1", log_revocation(P, "x", state_seq=266240), "max pins, 32-of-32")
    add("seallink-log-reinstatement/1", log_reinstatement(P, "x", state_seq=266241), "max pins, 32-of-32")
    add("seallink-origin/1", origin(0), "person + guardian_policy(8) + name_recovery, max pins, 32-of-32, no identity_commitments")
    add("seallink-origin/1", origin(64), "same + 64 identity_commitments (64-char keys)")
    for npart in (32, 17, 16):
        add("seallink-contract/1", contract(npart), f"{npart} parties, each NamePin max + 32-key signing_policy, 32-key arbiter")
    for npart in (32, 29, 28):
        add("seallink-contract/1", contract(npart, maxpins=False, minimal_ids=True),
            f"{npart} parties, 32-key signing_policy ONLY (optional name_pin omitted, 3-char party_id), 32-key arbiter")
    add("seallink-contract/1", contract(32, maxpins=False, policy_n=3, minimal_ids=True), "32 parties, 3-key signing_policy, no name_pin")

    # FIDO2 DeviceSignatureSet sizing (SPEC-06:179 '<= 24 webauthn-fido2 signers ... ~580-650 B per entry')
    fido = []
    for host_len, extra in ((11, False), (11, True), (64, True), (253, True)):
        for n in (24, 32):
            ss, cdlen = fido2_sigset(n, host_len, extra)
            errs = schema_errors(ss, target="schemas/common.schema.json#/$defs/DeviceSignatureSet")
            per = (size(ss["sigs"]) - 2) / n
            fido.append({"signers": n, "origin_host_len": host_len, "chrome_extra_key": extra,
                         "client_data_json_bytes": cdlen, "per_entry_bytes": round(per, 1),
                         "sigset_bytes": size(ss), "schema_valid": not errs})
    write_json(os.path.join(WORKDIR, "measurements_type_sweep.json"), {"rows": rows, "fido2_sigsets": fido})

    print(f"{'type':32s} {'bytes':>8s} {'max':>8s} {'fits':>5s} {'headroom':>9s}  variant")
    for r in rows:
        print(f"{r['type']:32s} {r['bytes']:8d} {r['max_bytes']:8d} {str(r['fits']):>5s} {r['headroom']:9d}  "
              f"{r['variant']}{'' if r['schema_valid'] else '  INVALID: ' + r['schema_errors'][0]}")
    print("\nFIDO2 DeviceSignatureSet (16,384 B session-open/owner-command/auth-* cap):")
    for f in fido:
        print(f"   n={f['signers']:2d} host={f['origin_host_len']:3d} chrome_extra={str(f['chrome_extra_key']):5s} "
              f"clientDataJSON={f['client_data_json_bytes']:3d} B  per-entry={f['per_entry_bytes']:7.1f} B  "
              f"sigset={f['sigset_bytes']:6d} B  valid={f['schema_valid']}")
    if not all(r["schema_valid"] for r in rows) or not all(f["schema_valid"] for f in fido):
        print("ERROR: invalid instance")
        sys.exit(2)
    over = sorted({(r["type"], r["variant"]) for r in rows if not r["fits"]})
    for o in over:
        print("OVER:", o)
    result(bool(over), f"{len(over)} forced-structure maxima exceed max_bytes: " + "; ".join(f"{t} [{v}]" for t, v in over)
           if over else "all forced-structure maxima fit")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        import traceback
        traceback.print_exc()
        print("RESULT: NOT-CONFIRMED -- error")
        sys.exit(2)
