#!/usr/bin/env python3
"""
Negative battery backing the "VERIFIED — NO EXPLOIT FOUND" list of findings_stmt.md
(statements, salted sets, owner commands, auth challenge, assents, terminations).

NOT a vulnerability PoC: every row is an attack the verifier is EXPECTED to refuse (plus positive
controls marked ADMIT). Exit status 0 iff every row yields exactly the expected verdict, i.e. none
of these attack classes produced a false admit on tools/seallink_verifier.py @ v1.0.0-draft.16.

Run from the repo root:  .temp/venv/bin/python audit-artifacts/spec3-auth/checks_stmt_negative_battery.py
Deterministic, no network, no file writes.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
ROWS: list[tuple[str, str, str]] = []


def _h(label: str) -> str:
    return rm._h32("stmt-bat:" + label)


def _kp(label: str) -> dict[str, Any]:
    return rm._kp("stmt-bat:" + label)


def V(**kw: Any) -> sv.Tier1Verifier:
    kw.setdefault("enabled_modules", ["core", "webauthn-fido2", "service-migration"])
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True, **kw)


def CV(chain: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView(copy.deepcopy(chain))


def J(tag: str, **extra: Any) -> sv.FencedJournal:
    return sv.FencedJournal.from_dict({"journal_id": _h("j-" + tag), **extra})


def row(label: str, expected: str, fn: Callable[[], Any]) -> None:
    try:
        res = fn()
        got = (res.refusal_code or res.verdict) if hasattr(res, "verdict") else str(res)
    except Exception as exc:  # a crash is never an acceptable refusal
        got = f"EXCEPTION:{type(exc).__name__}"
    ROWS.append((label, expected, got))


# ---------------------------------------------------------------------------------------------
# Shared fixture: id/alice with link.grant, confirmed manifest, sets.auth + sets.devices
# ---------------------------------------------------------------------------------------------
fx = rm._base_invocation_fixture()
NOW = fx["chain"]["now"]
GR = fx["_keys"]["alice_gr"]
ISS = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
K = {n: _kp(n) for n in ("l0", "l1", "l2", "auth1", "stranger", "other-own", "other-dev")}
ED_SEED = sl.deterministic_ed25519_seed("stmt-bat-ed")
ED_PK = sl.ed25519_pubkey(ED_SEED)
P256_SK = sl.deterministic_p256_privkey("stmt-bat-p256")
P256_PK = sl.p256_compressed_pubkey(P256_SK)
SEAL_POL = {"kind": "key", "pk": _kp("seal")["comp"]}
SEAL_TX, SEAL_TX_SPENT, SEAL_TX_UNCONF = _h("seal-tx"), _h("seal-tx-spent"), _h("seal-tx-unconf")
fx["chain"]["txs"][SEAL_TX] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(SEAL_POL)}}}
fx["chain"]["txs"][SEAL_TX_SPENT] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(SEAL_POL), "spent_by_txid": _h("seal-spend")}}}
fx["chain"]["txs"][_h("seal-spend")] = {"confirmed_height": 749950, "inputs": [sv.make_segwit_input(SEAL_TX_SPENT, 0)], "outputs": {}}
fx["chain"]["txs"][SEAL_TX_UNCONF] = {"confirmed_height": None, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(SEAL_POL)}}}
SEAL = {"script_policy": SEAL_POL, "txid": SEAL_TX, "vout": 0}
SEAL_SPENT = {"script_policy": SEAL_POL, "txid": SEAL_TX_SPENT, "vout": 0}
SEAL_UNCONF = {"script_policy": SEAL_POL, "txid": SEAL_TX_UNCONF, "vout": 0}

DH, DPS = rm.make_salted_device_set("id/alice", [
    {"alg": "bip340", "ceiling": 0, "key": K["l0"]["xonly"], "label": "l0", "presence": False, "seal": SEAL},
    {"alg": "bip340", "ceiling": 1, "key": K["l1"]["xonly"], "label": "l1", "presence": False, "seal": SEAL},
    {"alg": "bip340", "ceiling": 2, "key": K["l2"]["xonly"], "label": "l2", "presence": True, "seal": SEAL},
    {"alg": "ssh-ed25519", "ceiling": 1, "key": ED_PK, "label": "ssh", "presence": "none", "seal": SEAL},
    {"alg": "bip340", "ceiling": 2, "key": _kp("dev-revoked")["xonly"], "label": "revoked", "presence": True, "seal": SEAL_SPENT},
    {"alg": "bip340", "ceiling": 2, "key": _kp("dev-unconf")["xonly"], "label": "unconf", "presence": True, "seal": SEAL_UNCONF},
], salt_prefix="stmt-bat-dev")
AH, APS = rm.make_salted_auth_set("id/alice", [
    {"alg": "bip340", "key": K["auth1"]["xonly"], "label": "a1", "seal": SEAL},
    {"alg": "p256", "key": P256_PK, "label": "a2", "seal": SEAL},
], salt_prefix="stmt-bat-auth")
CHAIN = copy.deepcopy(fx["chain"])
MAN = rm.bind_sets_manifest(CHAIN, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], auth_head=AH, device_head=DH,
                            extra_link={"grant": GR["xonly"]})
MAN_H = sl.content_addr(MAN)

# a second, unrelated owner with its own devices set (for cross-owner replays)
OTHER_REG = {"txid": _h("other-reg"), "vout": 0}
OTHER_POL = {"kind": "key", "pk": K["other-own"]["comp"]}
ODH, ODPS = rm.make_salted_device_set("id/other", [{"alg": "bip340", "ceiling": 2, "key": K["l2"]["xonly"], "label": "x", "presence": True, "seal": SEAL}], salt_prefix="stmt-bat-other")
OTHER_MAN = rm.bind_sets_manifest(CHAIN, "id/other", OTHER_POL, OTHER_REG, device_head=ODH)


def stmt_payload(kind: str = "profile-section", subject: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "genesis": GEN, "issuer": ISS, "network": "main", "not_after": NOW + 600, "not_before": NOW, "seq": 1,
        "statement_kind": kind, "subject": subject or {"section_kind": "org.seallink.profile/bio"}, "type": "seallink-statement/1",
    }
    if kind in ("profile-section", "config-section"):
        p["body_sha256"] = _h("body")
    p.update(kw)
    return p


def stmt(sk: bytes | None = None, alg: str = "bip340", **kw: Any) -> dict[str, Any]:
    return sl.sign_envelope(stmt_payload(**kw), [sk or GR["sk"]], alg=alg)


def vs(env: dict[str, Any], chain: dict[str, Any] | None = None, **kw: Any) -> Any:
    return V().verify_statement(env, CV(chain or CHAIN), **kw)


CFG_SUBJ = {"host_id": "id/station-a", "section": "net"}
ROOT_SUBJ = {"host_id": "id/station-a", "new_role_policy": {"m": 1, "pks": [K["stranger"]["xonly"]]}}

# ============================ 1. Statements =====================================================
row("stmt  + link.grant signed profile-section (control)", "ADMIT", lambda: vs(stmt()))
row("stmt  + L1 device, local host (control)", "ADMIT", lambda: vs(stmt(K["l1"]["sk"]), device_proof=DPS[1], owner_manifest=MAN))
row("stmt  foreign verifier, bip340 L2 device + DeviceEntryProof", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(K["l2"]["sk"]), device_proof=DPS[2], owner_manifest=MAN, is_foreign_service=True))
row("stmt  foreign verifier, ssh-ed25519 device + proof (transport-binding)", "DEVICE_UNAUTHORIZED", lambda: vs(
    stmt(ED_SEED, alg="ssh-ed25519", kind="transport-binding", subject={"endpoint": "ssh://a.example.org", "key_alg": "ed25519", "key_hex": ED_PK, "transport": "ssh"}),
    device_proof=DPS[3], owner_manifest=MAN, is_foreign_service=True))
row("stmt  foreign verifier, ssh-ed25519 device sig, proof WITHHELD", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(ED_SEED, alg="ssh-ed25519"), is_foreign_service=True))
row("stmt  foreign verifier, bip340 device sig, proof WITHHELD", "WIRE_SIGNATURE", lambda: vs(stmt(K["l2"]["sk"]), is_foreign_service=True))
row("stmt  identity-link device-signed at foreign verifier", "DEVICE_UNAUTHORIZED", lambda: vs(
    stmt(K["l2"]["sk"], kind="identity-link", subject={"peer": {"name": "id/other", "owner_policy": OTHER_POL, "registration": OTHER_REG}, "relation": "contact"}),
    device_proof=DPS[2], owner_manifest=MAN, is_foreign_service=True))
row("stmt  privileged root-rotate signed by L2 device (schema allows bip340)", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(K["l2"]["sk"], kind="root-rotate", subject=ROOT_SUBJ), device_proof=DPS[2], owner_manifest=MAN))
row("stmt  privileged root-rotate with non-bip340 device alg", "WIRE_MEMBER", lambda: vs(stmt(ED_SEED, alg="ssh-ed25519", kind="root-rotate", subject=ROOT_SUBJ), device_proof=DPS[3], owner_manifest=MAN))
row("stmt  config-section by L1 device (needs ceiling 2)", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(K["l1"]["sk"], kind="config-section", subject=CFG_SUBJ), device_proof=DPS[1], owner_manifest=MAN))
row("stmt  profile-section by L0 device", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(K["l0"]["sk"]), device_proof=DPS[0], owner_manifest=MAN))
row("stmt  device key not in set (proof of another entry)", "DEVICE_UNAUTHORIZED", lambda: vs(stmt(K["stranger"]["sk"]), device_proof=DPS[1], owner_manifest=MAN))
row("stmt  AuthEntryProof offered as device_proof (auth key signs statement)", "WIRE_TYPE", lambda: vs(stmt(K["auth1"]["sk"]), device_proof=APS[0], owner_manifest=MAN))
row("stmt  DeviceEntryProof of ANOTHER owner replayed for id/alice", "MANIFEST_MISMATCH", lambda: vs(stmt(K["l2"]["sk"]), device_proof=ODPS[0], owner_manifest=MAN))
row("stmt  device entry with spent seal", "SEAL_SPENT", lambda: vs(stmt(_kp("dev-revoked")["sk"]), device_proof=DPS[4], owner_manifest=MAN))
row("stmt  device entry with unconfirmed seal", "SEAL_UNAVAILABLE", lambda: vs(stmt(_kp("dev-unconf")["sk"]), device_proof=DPS[5], owner_manifest=MAN))
row("stmt  signed by stranger key claiming link.grant", "WIRE_SIGNATURE", lambda: vs(stmt(K["stranger"]["sk"])))
row("stmt  not_after == now (expired)", "INVOKE_TIME_INVALID", lambda: vs(stmt(not_after=NOW)))
row("stmt  not_before in the future", "INVOKE_TIME_INVALID", lambda: vs(stmt(not_before=NOW + 1)))
row("stmt  wrong genesis", "CHAIN_MISMATCH", lambda: vs(stmt(genesis=_h("other-genesis"))))
row("stmt  issuer pin with foreign registration", "NAME_OWNER_MISMATCH", lambda: vs(stmt(issuer={**ISS, "registration": OTHER_REG})))
row("stmt  optional seal already spent", "SEAL_SPENT", lambda: vs(stmt(seal=SEAL_SPENT)))
row("stmt  guardian_context on a non-identity-link kind", "WIRE_MEMBER", lambda: vs({
    "guardian_approvals": [{"guardian_name": "id/g", "revision": 1, "signatures": sl.sign_envelope({"type": "x"}, [GR["sk"]])["signatures"], "slot": 1}],
    "payload": stmt_payload(guardian_context={"event_class": "contract_assent", "origin_id": _h("oid"), "revision": 1, "ward_name": "id/alice"})}))


def rotated_chain() -> dict[str, Any]:
    ch = copy.deepcopy(CHAIN)
    ch["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": GR["xonly"]}, "m": {"h": MAN_H, "s": 1}},
        first_height=748000, update_height=749000,
        extra_updates=[{"txid": _h("grant-rot"), "confirmed_height": 749500, "value": {"link": {"grant": K["stranger"]["xonly"]}, "m": {"h": MAN_H, "s": 1}}}],
    )
    return ch


row("stmt  signed by ROTATED-OUT link.grant key", "WIRE_SIGNATURE", lambda: vs(stmt(), chain=rotated_chain()))

# transport / key_alg matrix and salted private bodies
def tb(transport: str, key_alg: str, key_hex: str) -> dict[str, Any]:
    return stmt(kind="transport-binding", subject={"endpoint": "x", "key_alg": key_alg, "key_hex": key_hex, "transport": transport})


row("tb    nostr + bip340 (control)", "ADMIT", lambda: vs(tb("nostr", "bip340", K["l0"]["xonly"])))
row("tb    nostr + ed25519", "WIRE_MEMBER", lambda: vs(tb("nostr", "ed25519", ED_PK)))
row("tb    ssh + bip340", "WIRE_MEMBER", lambda: vs(tb("ssh", "bip340", K["l0"]["xonly"])))
row("tb    'Nostr' case variant + ed25519", "WIRE_MEMBER", lambda: vs(tb("Nostr", "ed25519", ED_PK)))
row("tb    'nostr.x' pseudo-custom transport", "WIRE_MEMBER", lambda: vs(tb("nostr.x", "ed25519", ED_PK)))
row("tb    https-tls-spki + sha256-fingerprint", "WIRE_MEMBER", lambda: vs(tb("https-tls-spki", "sha256-fingerprint", _h("fp"))))
row("tb    nostr + bip340 with off-curve key", "WIRE_KEY", lambda: vs(tb("nostr", "bip340", "ff" * 32)))
row("tb    age + x25519 low-order u=0", "WIRE_KEY", lambda: vs(tb("age", "x25519", "00" * 32)))

BODY, SALT = b"+374 55 000000", _h("body-salt")
PRIV = {"section_kind": "org.seallink.profile/phone", "visibility": "private"}
GOOD = sl.tagged_hash("seallink-clause/1", bytes.fromhex(SALT) + BODY).hex()
row("priv  salted body disclosed correctly (control)", "ADMIT", lambda: vs(stmt(subject=PRIV, body_sha256=GOOD), private_body_bytes=BODY, private_body_salt_hex=SALT))
row("priv  different body under the same salt", "MANIFEST_MISMATCH", lambda: vs(stmt(subject=PRIV, body_sha256=GOOD), private_body_bytes=b"+374 55 111111", private_body_salt_hex=SALT))
row("priv  different salt", "MANIFEST_MISMATCH", lambda: vs(stmt(subject=PRIV, body_sha256=GOOD), private_body_bytes=BODY, private_body_salt_hex=_h("other-salt")))
row("priv  UNSALTED commitment SHA256(body)", "MANIFEST_MISMATCH", lambda: vs(stmt(subject=PRIV, body_sha256=sl.sha256(BODY).hex()), private_body_bytes=BODY, private_body_salt_hex=SALT))
row("priv  body disclosed without salt", "MANIFEST_MISMATCH", lambda: vs(stmt(subject=PRIV, body_sha256=sl.sha256(BODY).hex()), private_body_bytes=BODY))
row("priv  16-byte salt", "MANIFEST_MISMATCH", lambda: vs(stmt(subject=PRIV, body_sha256=sl.tagged_hash("seallink-clause/1", bytes.fromhex(SALT[:32]) + BODY).hex()), private_body_bytes=BODY, private_body_salt_hex=SALT[:32]))
row("priv  private + locators", "WIRE_MEMBER", lambda: vs(stmt(subject=PRIV, body_sha256=GOOD, locators=["https://cdn.example.org/x.bin"])))

# ============================ 2. Salted sets ====================================================
def vse(proof: Any, kind: str, owner: str = "id/alice", man: dict[str, Any] | None = None, chain: dict[str, Any] | None = None, **kw: Any) -> Any:
    return V().verify_set_entry(proof, kind, owner, CV(chain or CHAIN), owner_manifest=man or MAN, **kw)


def mut(proof: dict[str, Any], fn: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    p = copy.deepcopy(proof)
    fn(p)
    return p


row("set   auth entry (control)", "ADMIT", lambda: vse(APS[0], "auth"))
row("set   devices entry (control)", "ADMIT", lambda: vse(DPS[2], "devices"))
row("set   AuthEntryProof verified as set_kind=devices", "WIRE_TYPE", lambda: vse(APS[0], "devices"))
row("set   DeviceEntryProof verified as set_kind=auth", "WIRE_TYPE", lambda: vse(DPS[2], "auth"))
row("set   auth entry + auth proof under the DEVICES head", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p.__setitem__("head", DH)), "auth"))
row("set   device entry with head.set_kind relabelled 'auth'", "MANIFEST_MISMATCH", lambda: vse(mut(DPS[2], lambda p: p["head"].__setitem__("set_kind", "auth")), "devices"))
row("set   device entry relabelled type=seallink-auth-entry/1", "WIRE_MEMBER", lambda: vse(mut(DPS[2], lambda p: p["entry"].__setitem__("type", "seallink-auth-entry/1")), "auth"))
row("set   15 steps", "WIRE_MEMBER", lambda: vse(mut(APS[0], lambda p: p["proof"]["steps"].pop()), "auth"))
row("set   17 steps", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["proof"]["steps"].append({"hash": _h("pad"), "side": "L"})), "auth"))
row("set   tampered sibling", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["proof"]["steps"][3].__setitem__("hash", _h("sib"))), "auth"))
row("set   flipped side bit (slot index malleability)", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["proof"]["steps"][0].__setitem__("side", "L" if p["proof"]["steps"][0]["side"] == "R" else "R")), "auth"))
row("set   entry salt changed (leaf malleability)", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["entry"].__setitem__("salt", _h("salt2"))), "auth"))
row("set   proof.root replaced, head untouched", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["proof"].__setitem__("root", _h("root"))), "auth"))
row("set   head.merkle_root replaced (unanchored head)", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["head"].__setitem__("merkle_root", p["proof"]["root"][::-1])), "auth"))
row("set   head.seq bumped", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["head"].__setitem__("seq", 2)), "auth"))
row("set   proof of another owner's devices set", "MANIFEST_MISMATCH", lambda: vse(ODPS[0], "devices"))
row("set   entry.owner rewritten", "MANIFEST_MISMATCH", lambda: vse(mut(APS[0], lambda p: p["entry"].__setitem__("owner", "id/other")), "auth"))
row("set   extra member in proof bundle", "WIRE_MEMBER", lambda: vse({**APS[0], "x": 1}, "auth"))
row("set   unknown set_kind", "WIRE_MEMBER", lambda: vse(APS[0], "cards"))
row("set   entry seal spent", "SEAL_SPENT", lambda: vse(DPS[4], "devices"))
row("set   entry seal unconfirmed", "SEAL_UNAVAILABLE", lambda: vse(DPS[5], "devices"))
row("set   required_depth above seal depth", "SEAL_UNAVAILABLE", lambda: vse(DPS[2], "devices", required_depth=100000))


def second_preimage() -> dict[str, Any]:
    """Present an INTERNAL node as if it were a leaf digest (16-step proof = [fake step] + real steps[1:])."""
    p = copy.deepcopy(APS[0])
    node1 = sl.merkle_node(sl.merkle_leaf(p["proof"]["leaf_digest"]), bytes.fromhex(p["proof"]["steps"][0]["hash"])) if p["proof"]["steps"][0]["side"] == "R" \
        else sl.merkle_node(bytes.fromhex(p["proof"]["steps"][0]["hash"]), sl.merkle_leaf(p["proof"]["leaf_digest"]))
    p["proof"]["leaf_digest"] = node1.hex()
    return p


row("set   internal node offered as leaf_digest", "MANIFEST_MISMATCH", lambda: vse(second_preimage(), "auth"))


def stale_head_chain() -> tuple[dict[str, Any], dict[str, Any]]:
    """Owner rotated sets.auth (seq 2, new key); attacker replays the seq-1 head/entry/proof."""
    ch = copy.deepcopy(CHAIN)
    ah2, _ = rm.make_salted_auth_set("id/alice", [{"alg": "bip340", "key": K["stranger"]["xonly"], "label": "new", "seal": SEAL}], seq=2, salt_prefix="stmt-bat-auth2")
    man2 = rm.bind_sets_manifest(ch, "id/alice", fx["_alice_owner_pol"], fx["_alice_reg"], auth_head=ah2, device_head=DH, seq=2, extra_link={"grant": GR["xonly"]})
    return ch, man2


row("set   STALE sets.auth head (seq 1) replayed after rotation to seq 2", "MANIFEST_MISMATCH", lambda: (lambda c: vse(APS[0], "auth", man=c[1], chain=c[0]))(stale_head_chain()))
row("set   stale MANIFEST presented after rotation", "MANIFEST_MISMATCH", lambda: (lambda c: vse(APS[0], "auth", man=MAN, chain=c[0]))(stale_head_chain()))

# ============================ 3. Owner command =================================================
def cmd(sk: bytes, alg: str = "bip340", **kw: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": NOW + 300, "genesis": GEN, "iat": NOW, "level": 2,
        "network": "main", "nonce": _h("oc-nonce"), "owner": "id/alice", "target_executor": "id/station-a", "type": "seallink-owner-command/1",
    }
    p.update(kw)
    return sl.sign_envelope(p, [sk], alg=alg)


def voc(env: dict[str, Any], proof: Any, foreign: bool = False, **kw: Any) -> Any:
    kw.setdefault("owner_manifest", MAN)
    kw.setdefault("journal", J("oc"))
    kw.setdefault("expected_target_executor", "id/station-a")
    return V().verify_owner_command(env, proof, foreign, CV(CHAIN), **kw)


DISPATCH = {"arguments": {"brief_sha256": _h("brief"), "run_id": "run-1"}, "command": "agent-dispatch"}
row("oc    L2 device keyholder-halt (control)", "ADMIT", lambda: voc(cmd(K["l2"]["sk"]), DPS[2]))
row("oc    foreign service", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(K["l2"]["sk"]), DPS[2], True))
row("oc    L1 device issues level-2 command", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(K["l1"]["sk"]), DPS[1]))
row("oc    level downgrade: keyholder-halt declared level 1", "WIRE_MEMBER", lambda: voc(cmd(K["l1"]["sk"], level=1), DPS[1]))
row("oc    L0 device dispatch declared level 1", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(K["l0"]["sk"], level=1, **DISPATCH), DPS[0]))
row("oc    L0 device dispatch level 0 (control)", "ADMIT", lambda: voc(cmd(K["l0"]["sk"], level=0, **DISPATCH), DPS[0]))
row("oc    sets.AUTH key + AuthEntryProof signs owner command", "WIRE_TYPE", lambda: voc(cmd(K["auth1"]["sk"]), APS[0]))
row("oc    link.grant key signs owner command (no device entry)", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(GR["sk"]), DPS[2]))
row("oc    device proof of another owner", "MANIFEST_MISMATCH", lambda: voc(cmd(K["l2"]["sk"]), ODPS[0]))
row("oc    owner = id/other but alice's manifest/proof", "MANIFEST_MISMATCH", lambda: voc(cmd(K["l2"]["sk"], owner="id/other"), DPS[2]))
row("oc    revoked device (seal spent)", "SEAL_SPENT", lambda: voc(cmd(_kp("dev-revoked")["sk"]), DPS[4]))
row("oc    expired", "INVOKE_TIME_INVALID", lambda: voc(cmd(K["l2"]["sk"], exp=NOW), DPS[2]))
row("oc    wrong target executor", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(K["l2"]["sk"], target_executor="id/station-z"), DPS[2]))
row("oc    nonce already journaled", "INVOKE_REPLAY", lambda: (lambda j: (voc(cmd(K["l2"]["sk"]), DPS[2], journal=j), voc(cmd(K["l2"]["sk"]), DPS[2], journal=j))[1])(J("oc-replay")))
row("oc    ssh-ed25519 device, alg stripped to plain ed25519", "DEVICE_UNAUTHORIZED", lambda: voc(cmd(ED_SEED, alg="ed25519", level=1, **DISPATCH), DPS[3]))

# ============================ 4. Auth challenge / upgrade =======================================
SVC = "sso.example.org"


def aj(nonce: str, svc: str = SVC, iat: int = NOW, exp: int = NOW + 60, **kw: Any) -> sv.FencedJournal:
    return J("auth-" + nonce[:8], auth_nonces={nonce: {"expires_at": exp, "issued_at": iat, "service_id": svc, "used": False, **kw}})


def chal(sk: Any = None, alg: str = "bip340", tag: str = "n", **kw: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "auth_alg": "bip340", "auth_pubkey": K["auth1"]["xonly"], "expires_at": NOW + 60, "genesis": GEN, "issued_at": NOW,
        "name": "id/alice", "network": "main", "nonce": _h("ac-" + tag), "service_id": SVC, "type": "seallink-auth-challenge/1",
    }
    p.update(kw)
    for k_del in [k for k, val in p.items() if val is None]:
        del p[k_del]
    return sl.sign_envelope(p, [sk or K["auth1"]["sk"]], alg=alg)


def vac(env: dict[str, Any], journal: sv.FencedJournal | None = None, svc: str = SVC, proof: Any = "default", **kw: Any) -> Any:
    j = journal or aj(env["payload"]["nonce"])
    return V().verify_auth_challenge(env, CV(CHAIN), j, svc, {MAN_H: MAN}, auth_proof=(APS[0] if proof == "default" else proof), **kw)


row("auth  named bip340 login (control)", "ADMIT", lambda: vac(chal()))
row("auth  key-only provisional login (control)", "ADMIT", lambda: vac(chal(name=None), proof=None))
row("auth  nonce never issued by the service", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(), journal=J("empty")))
row("auth  nonce issued for ANOTHER service_id", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(), journal=aj(_h("ac-n"), svc="evil.example.net")))
row("auth  challenge names another service_id (relay)", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(service_id="evil.example.net")))
row("auth  nonce replay on the same journal", "AUTH_CHALLENGE_INVALID", lambda: (lambda j: (vac(chal(), journal=j), vac(chal(), journal=j))[1])(aj(_h("ac-n"))))
row("auth  client stretches expires_at beyond the record", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(expires_at=NOW + 600), journal=aj(_h("ac-n"))))
row("auth  service record TTL 121 s", "AUTH_CHALLENGE_EXPIRED", lambda: vac(chal(expires_at=NOW + 121), journal=aj(_h("ac-n"), exp=NOW + 121)))
row("auth  audience not expected", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(audience="https://rp.example.org")))
row("auth  channel_binding mismatch", "AUTH_CHALLENGE_INVALID", lambda: vac(chal(channel_binding=_h("cb-1")), journal=aj(_h("ac-n"), channel_binding=_h("cb-2"))))
row("auth  signed by a key other than auth_pubkey", "WIRE_SIGNATURE", lambda: vac(chal(sk=K["stranger"]["sk"])))
row("auth  named mode, AuthEntryProof withheld", "AUTH_KEY_UNPINNED", lambda: vac(chal(), proof=None))
row("auth  named mode, key not enrolled (other entry's proof)", "AUTH_KEY_UNPINNED", lambda: vac(chal(sk=K["stranger"]["sk"], auth_pubkey=K["stranger"]["xonly"])))
row("auth  DEVICE key + DeviceEntryProof used for login", "WIRE_TYPE", lambda: vac(chal(sk=K["l2"]["sk"], auth_pubkey=K["l2"]["xonly"]), proof=DPS[2]))
row("auth  link.grant key used for named login", "AUTH_KEY_UNPINNED", lambda: vac(chal(sk=GR["sk"], auth_pubkey=GR["xonly"])))
row("auth  p256 entry, alg claimed as fido2-es256", "AUTH_KEY_UNPINNED", lambda: vac(
    sl.sign_envelope({"auth_alg": "fido2-es256", "auth_pubkey": P256_PK, "expires_at": NOW + 60, "genesis": GEN, "issued_at": NOW, "name": "id/alice", "network": "main",
                      "nonce": _h("ac-f2"), "rp_id": "example.org", "service_id": SVC, "type": "seallink-auth-challenge/1"},
                     [P256_SK], alg="fido2-es256", rp_id="example.org", origin="https://sso.example.org"), proof=APS[1]))
row("auth  expected_registration pins another registration", "NAME_OWNER_MISMATCH", lambda: vac(chal(), expected_registration=OTHER_REG))


def upg(**kw: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "account_id": "acct-1", "auth_alg": "bip340", "auth_pubkey": K["auth1"]["xonly"], "expires_at": NOW + 60,
        "firstupdate_txid": fx["_alice_reg"]["txid"], "genesis": GEN, "issued_at": NOW, "name": "id/alice", "network": "main",
        "nonce": _h("au-n"), "service_id": SVC, "type": "seallink-auth-upgrade/1",
    }
    p.update(kw)
    return sl.sign_envelope(p, [kw.pop("_sk", None) or K["auth1"]["sk"]])


def vau(env: dict[str, Any], journal: sv.FencedJournal | None = None, prov: str | None = None, **kw: Any) -> Any:
    return V().verify_auth_upgrade(env, SVC, prov or K["auth1"]["xonly"], CV(CHAIN), journal or aj(env["payload"]["nonce"]), {MAN_H: MAN}, auth_proof=APS[0], **kw)


row("upg   provisional cell upgraded (control)", "ADMIT", lambda: vau(upg(), expected_account_id="acct-1"))
row("upg   nonce not issued by the service", "AUTH_CHALLENGE_INVALID", lambda: vau(upg(), journal=J("empty-u")))
row("upg   different provisional key on file", "AUTH_KEY_UNPINNED", lambda: vau(upg(), prov=K["stranger"]["xonly"]))
row("upg   account_id of another cell", "AUTH_CHALLENGE_INVALID", lambda: vau(upg(account_id="acct-victim"), expected_account_id="acct-1"))
row("upg   firstupdate_txid of another registration", "NAME_OWNER_MISMATCH", lambda: vau(upg(firstupdate_txid=OTHER_REG["txid"])))

# ============================ 5. Assents / terminations =========================================
CF = rm._contract_fx()
CK = CF["_keys"]
CONTRACT = CF["bundle"]["contract"]
CID = sl.object_id(CONTRACT)
C_CHAIN = CF["chain"]


def assent(party_id: str, role: str, sks: list[bytes], *, target: str = CID, iat: int = 1795220000, exp: int = 1795400000, pol: list[str] | None = None, m: int | None = None) -> dict[str, Any]:
    return sl.sign_envelope({
        "expires_at": exp, "genesis": GEN, "issued_at": iat, "network": "main", "nonce": _h("as-" + party_id), "party_id": party_id,
        "party_role": role, "target_id": target, "target_type": "seallink-contract/1", "type": "seallink-assent/1",
    }, sks, policy_pks=pol, m=m)


def vas(env: dict[str, Any], contract: dict[str, Any] = CONTRACT, **kw: Any) -> Any:
    return V().verify_assent(env, contract, None, CV(C_CHAIN), **kw)


def vca(assents: list[dict[str, Any]], contract: dict[str, Any] = CONTRACT) -> Any:
    return V().verify_contract_assents(contract, assents, None, CV(C_CHAIN))


A_CLIENT = assent("client-1", "client", [CK["alice_gr"]["sk"]])
A_WORKER = assent("worker-1", "worker", [CK["agent_req"]["sk"]])
row("asnt  both parties assent (control)", "ADMIT", lambda: vca([A_CLIENT, A_WORKER]))
row("asnt  non-party key signs as worker-1", "WIRE_SIGNATURE", lambda: vas(assent("worker-1", "worker", [K["stranger"]["sk"]])))
row("asnt  client signs an assent labelled party_id=worker-1", "WIRE_SIGNATURE", lambda: vas(assent("worker-1", "worker", [CK["alice_gr"]["sk"]])))
row("asnt  unknown party_id", "CONTRACT_ASSENT_INVALID", lambda: vas(assent("worker-9", "worker", [CK["agent_req"]["sk"]])))
row("asnt  right party_id, wrong party_role", "CONTRACT_ASSENT_INVALID", lambda: vas(assent("worker-1", "client", [CK["agent_req"]["sk"]])))
row("asnt  assent over a different contract_id", "CONTRACT_ASSENT_INVALID", lambda: vas(assent("worker-1", "worker", [CK["agent_req"]["sk"]], target=_h("other-contract"))))
row("asnt  TTL > 72 h", "CONTRACT_ASSENT_INVALID", lambda: vas(assent("worker-1", "worker", [CK["agent_req"]["sk"]], exp=1795220000 + 259201)))
row("asnt  expired at anchor_time", "CONTRACT_ASSENT_INVALID", lambda: vas(A_WORKER, anchor_height=749999, anchor_time=1795400000))
row("asnt  post-dated at anchor_time", "CONTRACT_ASSENT_INVALID", lambda: vas(A_WORKER, anchor_height=749999, anchor_time=1795219999))
row("asnt  one party's assent presented twice", "CONTRACT_ASSENT_INVALID", lambda: vca([A_CLIENT, A_CLIENT]))
row("asnt  worker assent missing", "CONTRACT_ASSENT_INVALID", lambda: vca([A_CLIENT]))

T3 = sorted([CK["agent_req"]["xonly"], K["l1"]["xonly"], K["l2"]["xonly"]])
C_THR = copy.deepcopy(CONTRACT)
C_THR["parties"][1]["signing_policy"] = {"m": 2, "pks": T3}
CID_THR = sl.object_id(C_THR)
row("asnt  2-of-3 party policy, two distinct signers (control)", "ADMIT", lambda: vas(assent("worker-1", "worker", [CK["agent_req"]["sk"], K["l1"]["sk"]], target=CID_THR, pol=T3, m=2), C_THR))
row("asnt  2-of-3 party policy, single signer", "WIRE_SIGNATURE", lambda: vas(assent("worker-1", "worker", [CK["agent_req"]["sk"]], target=CID_THR, pol=T3, m=2), C_THR))


def dup_sig() -> dict[str, Any]:
    env = assent("worker-1", "worker", [CK["agent_req"]["sk"]], target=CID_THR, pol=T3, m=2)
    env["signatures"]["sigs"] = [env["signatures"]["sigs"][0], copy.deepcopy(env["signatures"]["sigs"][0])]
    return env


row("asnt  2-of-3 party policy, same signer counted twice", "WIRE_SIGNATURE", lambda: vas(dup_sig(), C_THR))
row("asnt  2-of-3 declared as 1-of-3 in signatures.policy", "WIRE_SIGNATURE", lambda: vas(assent("worker-1", "worker", [CK["agent_req"]["sk"]], target=CID_THR, pol=T3, m=1), C_THR))


def term(branch: str, sks: list[bytes], contract: dict[str, Any] = CONTRACT, cid: str | None = None) -> dict[str, Any]:
    return sl.sign_envelope({"contract_id": cid or sl.object_id(contract), "genesis": GEN, "issued_at": 1795220000, "network": "main",
                             "reason": "x", "termination_branch": branch, "type": "seallink-termination/1"}, sks)


ARB = _kp("arbiter")
C_ARB = copy.deepcopy(CONTRACT)
C_ARB["arbiter_signing_policy"] = {"m": 1, "pks": [ARB["xonly"]]}


def vt(env: dict[str, Any], contract: dict[str, Any] = CONTRACT) -> Any:
    return V().verify_termination(env, contract, CV(C_CHAIN))


row("term  party-signed either_party (control)", "ADMIT", lambda: vt(term("either_party", [CK["agent_req"]["sk"]])))
row("term  explicit arbiter on arbiter branch (control)", "ADMIT", lambda: vt(term("arbiter", [ARB["sk"]], C_ARB), C_ARB))
row("term  non-party key", "WIRE_SIGNATURE", lambda: vt(term("either_party", [K["stranger"]["sk"]])))
row("term  ordinary party on arbiter branch", "WIRE_SIGNATURE", lambda: vt(term("arbiter", [CK["agent_req"]["sk"]], C_ARB), C_ARB))
row("term  arbiter on an ordinary-party branch", "WIRE_SIGNATURE", lambda: vt(term("either_party", [ARB["sk"]], C_ARB), C_ARB))
row("term  arbiter branch on a contract without arbiter/moderator", "WIRE_SIGNATURE", lambda: vt(term("arbiter", [ARB["sk"]])))
row("term  replayed against another contract", "CONTRACT_ID_MISMATCH", lambda: vt(term("either_party", [CK["agent_req"]["sk"]]), C_ARB))


def main() -> int:
    bad = 0
    for label, expected, got in ROWS:
        ok = expected == got
        bad += 0 if ok else 1
        print(f"{'ok ' if ok else 'BAD'} {label:<74} expected={expected:<24} got={got}")
    print(f"\n{len(ROWS) - bad}/{len(ROWS)} rows as expected")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
