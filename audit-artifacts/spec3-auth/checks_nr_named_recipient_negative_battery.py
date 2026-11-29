#!/usr/bin/env python3
"""
Negative battery backing the "VERIFIED — NO EXPLOIT FOUND" claims of REPORT.md §Target 1
(named recipients via `manifest.sets.auth`, `min_presence`, unified `seallink-set-head/1`,
depth-2 `RecipientRule` narrowing, entry-seal depth).

Every row is an ATTACK that the verifier is expected to refuse (plus a few positive controls
marked `ADMIT`). Exit status 0 iff every row yields exactly the expected verdict — i.e. none of
these attack classes produced a false admit on `tools/seallink_verifier.py` @ draft.16.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = rm.GENESIS_MAIN
AGENT = "id/alice-acct-agent"
FIDO = ["core", "webauthn-fido2"]
RP = "seallink.example"

ROWS: list[tuple[str, str, set[str]]] = []


def _h32(label: str) -> str:
    return sl.sha256(f"nr-battery:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"nr-battery-{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


P256_SK = sl.deterministic_p256_privkey("nr-battery-passkey")
P256_PK = sl.p256_compressed_pubkey(P256_SK)
ED_SEED = sl.deterministic_ed25519_seed("nr-battery-ssh")
ED_PK = sl.ed25519_pubkey(ED_SEED)


def run(fx: dict[str, Any], *, opmin: int = 1, modules: list[str] | None = None) -> str:
    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS,
        operator_min_depth=opmin,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=modules,
    )
    res = v.verify_invocation(
        fx["invocation"],
        copy.deepcopy(fx["bundle"]),
        sv.ChainView(copy.deepcopy(fx["chain"])),
        sv.FencedJournal.from_dict({"journal_id": _h32("journal")}),
        fx["executor_cfg"],
        actual_message_meta=fx.get("actual_message_meta"),
    )
    return res.refusal_code or res.verdict


def check(label: str, got: str, expected: set[str] | str) -> None:
    exp = {expected} if isinstance(expected, str) else set(expected)
    ROWS.append((label, got, exp))


def agent_pin(fx: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    n = fx["chain"]["names"][AGENT]
    return n["registration"], n["updates"][-1]["owner_policy"]


def base_seal(fx: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(fx["bundle"]["recipient_auth_proof"]["entry"]["seal"])


def publish(fx: dict[str, Any], man: dict[str, Any], extra_value: dict[str, Any] | None = None) -> str:
    """Pin `man` in AGENT's confirmed, owner-authored name value (plus optional link/nostr members)."""
    reg, pol = agent_pin(fx)
    man_h = sl.content_addr(man)
    nval: dict[str, Any] = {"m": {"h": man_h, "s": man["seq"]}}
    nval.update(extra_value or {})
    fx["chain"]["names"][AGENT] = sv.make_name_history(AGENT, reg, pol, nval, first_height=748000, update_height=749000)
    fx["chain"].setdefault("manifests", {})[man_h] = man
    return man_h


def manifest_for(sets: dict[str, dict[str, Any]], seq: int = 1) -> dict[str, Any]:
    return {
        "network": "main",
        "owner": AGENT,
        "seq": seq,
        "sets": {k: {"seq": h["seq"], "sha256": sl.content_addr(h)} for k, h in sets.items()},
        "type": "seallink-manifest/1",
    }


def named(
    entries: list[dict[str, Any]],
    *,
    min_presence: str | None = None,
    extra_value: dict[str, Any] | None = None,
    signer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Root grant id/alice -> recipient.mode='name' AGENT, AGENT's sets.auth = `entries`, proof = entries[0]."""
    fx = rm._base_invocation_fixture()
    seal = base_seal(fx)
    for e in entries:
        e.setdefault("seal", seal)
    head, proofs = rm.make_salted_auth_set(AGENT, entries, salt_prefix="nr-battery")
    man = manifest_for({"auth": head})
    man_h = publish(fx, man, extra_value)
    reg, pol = agent_pin(fx)
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["recipient"] = {"mode": "name", "name": AGENT, "owner_policy": pol, "registration": reg}
    if min_presence:
        gp["recipient"]["min_presence"] = min_presence
    rm._reanchor_grant(fx, gp)
    if signer is not None:
        fx["invocation"] = signer(fx["invocation"]["payload"])
    fx["bundle"]["manifests"][man_h] = man
    fx["bundle"]["recipient_manifest"] = man
    fx["bundle"]["recipient_auth_proof"] = proofs[0]
    fx["_head"], fx["_proofs"], fx["_man"] = head, proofs, man
    return fx


def fido_signer(flags: int = 0x05, rp_id: str = RP, origin: str | None = None) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return lambda p: sl.sign_envelope(p, [P256_SK], alg="fido2-es256", rp_id=rp_id, origin=origin, fido2_flags=flags)


def bip_signer(k: dict[str, Any]) -> Callable[[dict[str, Any]], dict[str, Any]]:
    return lambda p: sl.sign_envelope(p, [k["sk"]])


def section_root_named() -> None:
    k1 = rm._base_invocation_fixture()["_keys"]["agent_req"]

    fx = named([{"key": k1["xonly"], "label": "a"}])
    check("control: bip340 sets.auth key invokes named grant", run(fx), "ADMIT")

    # --- cross-set_kind confusion (auth vs devices, both depth 16) ---
    fx = named([{"key": k1["xonly"], "label": "a"}])
    dhead, dproofs = rm.make_salted_device_set(
        AGENT, [{"ceiling": 2, "key": k1["xonly"], "label": "d", "presence": "declared", "seal": base_seal(fx)}], salt_prefix="nr-battery-dev"
    )
    man = manifest_for({"auth": fx["_head"], "devices": dhead})
    mh = publish(fx, man)
    fx["bundle"]["manifests"][mh] = man
    fx["bundle"]["recipient_manifest"] = man
    fx["bundle"]["recipient_auth_proof"] = dproofs[0]
    check("DeviceEntryProof (same key, same owner) presented as recipient_auth_proof", run(fx), {"WIRE_TYPE", "WIRE_MEMBER", "MANIFEST_MISMATCH"})

    fx = named([{"key": k1["xonly"], "label": "a"}])
    man = manifest_for({"auth": dhead})  # manifest pins the DEVICES head under sets.auth
    mh = publish(fx, man)
    fx["bundle"]["manifests"][mh] = man
    fx["bundle"]["recipient_manifest"] = man
    fx["bundle"]["recipient_auth_proof"] = dproofs[0]
    check("devices head pinned under manifest.sets.auth + DeviceEntryProof", run(fx), {"WIRE_TYPE", "WIRE_MEMBER", "MANIFEST_MISMATCH"})

    fx = named([{"key": k1["xonly"], "label": "a"}])
    bad_head = {**fx["_head"], "set_kind": "devices"}  # auth leaves under a head that claims set_kind=devices
    man = manifest_for({"auth": bad_head})
    mh = publish(fx, man)
    fx["bundle"]["manifests"][mh] = man
    fx["bundle"]["recipient_manifest"] = man
    fx["bundle"]["recipient_auth_proof"] = {**fx["_proofs"][0], "head": bad_head}
    check("auth leaves under head.set_kind='devices' pinned as sets.auth", run(fx), "MANIFEST_MISMATCH")

    # --- auth-entry substitution from a different owner ---
    mal = _kp("mallory-auth")
    fx = named([{"key": k1["xonly"], "label": "a"}], signer=bip_signer(mal))
    mhead, mproofs = rm.make_salted_auth_set("id/mallory", [{"key": mal["xonly"], "label": "m", "seal": base_seal(fx)}], salt_prefix="nr-battery-mal")
    fx["bundle"]["recipient_auth_proof"] = mproofs[0]
    check("attacker's own-name AuthEntryProof + victim's real manifest", run(fx), "MANIFEST_MISMATCH")
    forged_entry = {**mproofs[0]["entry"], "owner": AGENT}
    fx["bundle"]["recipient_auth_proof"] = {"entry": forged_entry, "head": fx["_head"], "proof": {**mproofs[0]["proof"], "leaf_digest": sl.signing_digest(forged_entry).hex(), "root": fx["_head"]["merkle_root"]}}
    check("forged entry (owner rewritten) grafted onto victim's real head", run(fx), "MANIFEST_MISMATCH")
    mman = {"network": "main", "owner": "id/mallory", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(mhead)}}, "type": "seallink-manifest/1"}
    fx["bundle"]["recipient_auth_proof"] = mproofs[0]
    fx["bundle"]["recipient_manifest"] = mman
    fx["bundle"]["manifests"] = {AGENT: mman}
    check("attacker's manifest + proof substituted for the recipient's", run(fx), "MANIFEST_MISMATCH")

    # --- stale sets.auth head / stale manifest replay after key removal ---
    k_old = _kp("removed-key")
    fx = named([{"key": k_old["xonly"], "label": "old"}, {"key": k1["xonly"], "label": "a"}], signer=bip_signer(k_old))
    old_head, old_proofs, old_man = fx["_head"], fx["_proofs"], fx["_man"]
    check("control: key still enrolled at seq=1", run(fx), "ADMIT")
    new_head, _ = rm.make_salted_auth_set(AGENT, [{"key": k1["xonly"], "label": "a", "seal": base_seal(fx)}], seq=2, salt_prefix="nr-battery-v2")
    new_man = manifest_for({"auth": new_head}, seq=2)
    mh2 = publish(fx, new_man)
    fx["bundle"]["manifests"] = {mh2: new_man, **{k: v for k, v in fx["bundle"]["manifests"].items() if v.get("owner") != AGENT}}
    fx["bundle"]["recipient_manifest"] = new_man
    fx["bundle"]["recipient_auth_proof"] = old_proofs[0]
    check("removed key: stale seq=1 head/proof vs current manifest (seq=2)", run(fx), "MANIFEST_MISMATCH")
    fx["bundle"]["recipient_manifest"] = old_man
    fx["bundle"]["manifests"][sl.content_addr(old_man)] = old_man
    fx["bundle"]["manifests"].pop(mh2)
    check("removed key: stale manifest (seq=1) replayed against on-chain m pin (seq=2)", run(fx), {"MANIFEST_MISMATCH", "MANIFEST_UNAVAILABLE"})

    # --- residual nostr / role-key authority (SL-IDEN-003) ---
    nostr = _kp("nostr")
    fx = named([{"key": k1["xonly"], "label": "a"}], extra_value={"nostr": nostr["xonly"]}, signer=bip_signer(nostr))
    check("name-value.nostr key signs invocation (no AuthEntry for it)", run(fx), "WIRE_SIGNATURE")
    fx = named([{"key": nostr["xonly"], "label": "n"}], extra_value={"nostr": nostr["xonly"]}, signer=bip_signer(nostr))
    check("nostr key enrolled in sets.auth (string form)", run(fx), "NAME_VALUE_INVALID")
    fx = named([{"key": nostr["xonly"], "label": "n"}], extra_value={"nostr": {"names": {"_": nostr["xonly"]}}}, signer=bip_signer(nostr))
    check("nostr key enrolled in sets.auth (NIP-05 names._ form)", run(fx), "NAME_VALUE_INVALID")
    gk = _kp("link-grant")
    fx = named([{"key": gk["xonly"], "label": "g"}], extra_value={"link": {"grant": gk["xonly"]}}, signer=bip_signer(gk))
    check("link.grant key enrolled in sets.auth", run(fx), "NAME_VALUE_INVALID")
    dorm = sl.sha256(sl.jcs_encode({"m": 1, "pks": [gk["xonly"]]})).hex()
    fx = named([{"key": gk["xonly"], "label": "g"}], extra_value={"link": {"cred": {"p": dorm}}}, signer=bip_signer(gk))
    check("dormant link.cred {p:H} 1-of-1 key enrolled in sets.auth", run(fx), "NAME_VALUE_INVALID")
    own = rm._base_invocation_fixture()["_keys"]["agent_own"]
    fx = named([{"key": own["xonly"], "label": "o"}], signer=bip_signer(own))
    check("cold owner_policy key x-coordinate enrolled in sets.auth", run(fx), "NAME_VALUE_INVALID")

    # --- entry seal liveness & operator_min_depth ---
    fx = named([{"key": k1["xonly"], "label": "a"}])
    s = base_seal(fx)
    fx["chain"]["txs"][s["txid"]]["outputs"][str(s["vout"])]["spent_by_txid"] = _h32("revoke-tx")
    check("entry.seal spent (owner revoked the key)", run(fx), "SEAL_SPENT")
    fx = named([{"key": k1["xonly"], "label": "a"}])
    fx["chain"]["txs"][s["txid"]]["outputs"][str(s["vout"])]["absent_from_utxo"] = True
    check("entry.seal absent_from_utxo", run(fx), "SEAL_SPENT")
    fresh = {"script_policy": s["script_policy"], "txid": _h32("fresh-seal"), "vout": 0}

    def fresh_fx() -> dict[str, Any]:
        f = named([{"key": k1["xonly"], "label": "a", "seal": copy.deepcopy(fresh)}])
        f["chain"]["txs"][fresh["txid"]] = {
            "confirmed_height": f["chain"]["tip_height"] - 2,  # depth 3
            "outputs": {"0": {"script_pubkey_hex": sl.compile_script_policy(fresh["script_policy"])[0].hex()}},
        }
        return f

    check("control: entry.seal depth 3, operator_min_depth 3", run(fresh_fx(), opmin=3), "ADMIT")
    check("entry.seal depth 3 < operator_min_depth 4", run(fresh_fx(), opmin=4), "SEAL_UNAVAILABLE")
    f = fresh_fx()
    f["chain"]["txs"][fresh["txid"]]["confirmed_height"] = None
    check("entry.seal unconfirmed (mempool only)", run(f), "SEAL_UNAVAILABLE")
    f = fresh_fx()
    f["chain"]["txs"][fresh["txid"]]["outputs"]["0"]["script_pubkey_hex"] = "0014" + "22" * 20
    check("entry.seal script does not match on-chain output", run(f), "SEAL_UNAVAILABLE")

    # --- proof shape / signature-policy shape ---
    fx = named([{"key": k1["xonly"], "label": "a"}])
    p = copy.deepcopy(fx["_proofs"][0])
    p["proof"]["steps"] = p["proof"]["steps"][:15]
    fx["bundle"]["recipient_auth_proof"] = p
    check("AuthEntryProof with 15 steps", run(fx), {"WIRE_MEMBER", "MANIFEST_MISMATCH"})
    p = copy.deepcopy(fx["_proofs"][0])
    p["proof"]["steps"] = p["proof"]["steps"] + [p["proof"]["steps"][-1]]
    fx["bundle"]["recipient_auth_proof"] = p
    check("AuthEntryProof with 17 steps", run(fx), {"WIRE_MEMBER", "MANIFEST_MISMATCH"})
    fx = named([{"key": k1["xonly"], "label": "a"}])
    fx["bundle"].pop("recipient_auth_proof")
    check("recipient_auth_proof omitted", run(fx), "WIRE_SIGNATURE")
    fx = named(
        [{"key": k1["xonly"], "label": "a"}],
        signer=lambda pl: sl.sign_envelope(pl, [mal["sk"]], policy_pks=[k1["xonly"], mal["xonly"]], m=1),
    )
    check("1-of-2 policy {enrolled key, attacker key} signed by attacker only", run(fx), "WIRE_SIGNATURE")


def section_presence() -> None:
    fido_uv = {"alg": "fido2-es256", "key": P256_PK, "label": "yk", "presence": "uv", "rp_id": RP}
    fido_up = {**fido_uv, "presence": "up"}
    ssh = {"alg": "ssh-ed25519", "key": ED_PK, "label": "ssh"}
    ssh_signer = lambda p: sl.sign_envelope(p, [ED_SEED], alg="ssh-ed25519")  # noqa: E731

    check("control: min_presence=uv, entry uv, UP|UV asserted", run(named([dict(fido_uv)], min_presence="uv", signer=fido_signer(0x05)), modules=FIDO), "ADMIT")
    check("core-only executor, FIDO2 named recipient", run(named([dict(fido_uv)], min_presence="uv", signer=fido_signer(0x05))), "ACTION_UNSUPPORTED")
    check("min_presence=uv, entry presence=up (assertion carries UV)", run(named([dict(fido_up)], min_presence="uv", signer=fido_signer(0x05)), modules=FIDO), "WIRE_SIGNATURE")
    check("min_presence=uv, entry uv, assertion UP only", run(named([dict(fido_uv)], min_presence="uv", signer=fido_signer(0x01)), modules=FIDO), "WIRE_SIGNATURE")
    check("min_presence=up, entry uv, assertion UP only (entry.presence governs)", run(named([dict(fido_uv)], min_presence="up", signer=fido_signer(0x01)), modules=FIDO), "WIRE_SIGNATURE")
    check("no min_presence, entry uv, assertion UP only", run(named([dict(fido_uv)], signer=fido_signer(0x01)), modules=FIDO), "WIRE_SIGNATURE")
    check("entry up, assertion with UP=0 (flags 0x04)", run(named([dict(fido_up)], signer=fido_signer(0x04)), modules=FIDO), "WIRE_SIGNATURE")
    check("min_presence=up satisfied by ssh-ed25519 key?", run(named([dict(ssh)], min_presence="up", signer=ssh_signer), modules=FIDO), "WIRE_SIGNATURE")
    check("control: ssh-ed25519 entry, no min_presence", run(named([dict(ssh)], signer=ssh_signer), modules=FIDO), "ADMIT")
    check("entry rp_id=A, assertion/policy rp_id=B (same passkey)", run(named([dict(fido_uv)], signer=fido_signer(0x05, rp_id="other.example")), modules=FIDO), "WIRE_SIGNATURE")
    check("assertion origin outside rp_id", run(named([dict(fido_uv)], signer=fido_signer(0x05, origin="https://evil.example")), modules=FIDO), "WIRE_SIGNATURE")
    # alg confusion on one key: enrolled as ssh-ed25519, signed as raw ed25519
    check("entry alg=ssh-ed25519, signature alg=ed25519 (same key)", run(named([dict(ssh)], signer=lambda p: sl.sign_envelope(p, [ED_SEED], alg="ed25519")), modules=FIDO), "WIRE_SIGNATURE")


def redelegate(
    rule: dict[str, Any],
    child_recipient: dict[str, Any],
    signer: Callable[[dict[str, Any]], dict[str, Any]],
    auth_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Stock depth-2 fixture with template.recipient_rule := rule and child.recipient := child_recipient."""
    f = rm._delegation_fx()
    parent_p = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    child_p = copy.deepcopy(f["bundle"]["grants"][1]["payload"])
    parent_p["delegate"]["groups"][0]["template"]["recipient_rule"] = rule
    parent_env = sl.sign_envelope(parent_p, [f["_keys"]["alice_gr"]["sk"]])
    pid = sl.object_id(parent_p)
    child_p["parent"]["grant_id"] = pid
    child_p["recipient"] = child_recipient
    child_env = sl.sign_envelope(child_p, [f["_del_k"]["sk"]])
    cid = sl.object_id(child_p)
    p_itx, c_itx = (pe["issuance_txid"] for pe in f["invocation"]["payload"]["proof_path"])
    for itx, env, gid in ((p_itx, parent_env, pid), (c_itx, child_env, cid)):
        f["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(
            0x01,
            sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(env), "grant_id": gid, "type": "seallink-issuance/1"}).hex(),
        ).hex()
    inv_p = copy.deepcopy(f["invocation"]["payload"])
    inv_p["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}, {"grant_id": cid, "issuance_txid": c_itx}]
    f["invocation"] = signer(inv_p)
    f["bundle"]["grants"] = [parent_env, child_env]
    if auth_entries is not None:
        seal = base_seal(f)
        for e in auth_entries:
            e.setdefault("seal", seal)
        head, proofs = rm.make_salted_auth_set(AGENT, auth_entries, salt_prefix="nr-battery-d2")
        man = manifest_for({"auth": head})
        mh = publish(f, man)
        f["bundle"]["manifests"][mh] = man
        f["bundle"]["recipient_manifest"] = man
        f["bundle"]["recipient_auth_proof"] = proofs[0]
    return f


def section_depth2() -> None:
    base = rm._base_invocation_fixture()
    reg, pol = agent_pin(base)
    k1 = base["_keys"]["agent_req"]
    name_pin = {"name": AGENT, "owner_policy": pol, "registration": reg}
    fido_uv = {"alg": "fido2-es256", "key": P256_PK, "label": "yk", "presence": "uv", "rp_id": RP}

    def rule_name(mp: str | None) -> dict[str, Any]:
        return {"mode": "exact_name", **name_pin, **({"min_presence": mp} if mp else {})}

    def rcpt_name(mp: str | None, pin: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"mode": "name", **(pin or name_pin), **({"min_presence": mp} if mp else {})}

    check("control d2: exact_name(uv) -> child name(uv), FIDO2 UV", run(redelegate(rule_name("uv"), rcpt_name("uv"), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO), "ADMIT")
    check("d2 exact_name(uv) -> child min_presence=up", run(redelegate(rule_name("uv"), rcpt_name("up"), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO), "GRANT_CHILD_WIDER")
    check("d2 exact_name(uv) -> child min_presence omitted", run(redelegate(rule_name("uv"), rcpt_name(None), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO), "GRANT_CHILD_WIDER")
    check("d2 exact_name(up) -> child min_presence omitted", run(redelegate(rule_name("up"), rcpt_name(None), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO), "GRANT_CHILD_WIDER")
    check("control d2: exact_name(up) -> child uv (narrowing)", run(redelegate(rule_name("up"), rcpt_name("uv"), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO), "ADMIT")
    other_pin = {"name": "id/alice", "owner_policy": base["_alice_owner_pol"], "registration": base["_alice_reg"]}
    check("d2 exact_name(AGENT) -> child names a different actor", run(redelegate(rule_name(None), rcpt_name(None, other_pin), bip_signer(k1), [{"key": k1["xonly"], "label": "a"}])), "GRANT_CHILD_WIDER")
    rereg = {**name_pin, "registration": {"txid": _h32("other-reg"), "vout": 0}}
    check("d2 exact_name -> same name string, different registration", run(redelegate(rule_name(None), rcpt_name(None, rereg), bip_signer(k1), [{"key": k1["xonly"], "label": "a"}])), "GRANT_CHILD_WIDER")
    check("d2 exact_name -> child mode=key with the enrolled auth key", run(redelegate(rule_name(None), {"key": k1["xonly"], "mode": "key"}, bip_signer(k1))), "GRANT_CHILD_WIDER")

    rule_key_uv = {"alg": "fido2-es256", "key": P256_PK, "mode": "exact_key", "presence": "uv", "rp_id": RP}
    rc_key = lambda pres, rp=RP: {"alg": "fido2-es256", "key": P256_PK, "mode": "key", "presence": pres, "rp_id": rp}  # noqa: E731
    check("control d2: exact_key(uv) -> child key(uv)", run(redelegate(rule_key_uv, rc_key("uv"), fido_signer(0x05)), modules=FIDO), "ADMIT")
    check("d2 exact_key(uv) -> child presence=up", run(redelegate(rule_key_uv, rc_key("up"), fido_signer(0x05)), modules=FIDO), "GRANT_CHILD_WIDER")
    check("d2 exact_key(rp A) -> child rp_id B", run(redelegate(rule_key_uv, rc_key("uv", "other.example"), fido_signer(0x05, rp_id="other.example")), modules=FIDO), "GRANT_CHILD_WIDER")

    ops = [{"name": "id/alice", "owner_policy": base["_alice_owner_pol"], "registration": base["_alice_reg"]}]
    check(
        "d2 member_class(uv) -> child min_presence=up",
        run(redelegate({"min_presence": "uv", "mode": "member_class", "operators": ops}, rcpt_name("up"), fido_signer(0x05), [dict(fido_uv)]), modules=FIDO),
        "GRANT_CHILD_WIDER",
    )
    check(
        "d2 member_class -> recipient with NO MemberEntryProof",
        run(redelegate({"mode": "member_class", "operators": ops}, rcpt_name(None), bip_signer(k1), [{"key": k1["xonly"], "label": "a"}])),
        "GRANT_CHILD_WIDER",
    )


def main() -> int:
    section_root_named()
    section_presence()
    section_depth2()
    bad = 0
    for label, got, exp in ROWS:
        ok = got in exp
        bad += 0 if ok else 1
        print(f"[{'ok' if ok else 'FAIL'}] {label:<78} -> {got:<22} expected {'/'.join(sorted(exp))}")
    print()
    print(f"{len(ROWS) - bad}/{len(ROWS)} rows as expected")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
