#!/usr/bin/env python3
"""
PoC for H-08 [Class I — MEDIUM]: age Transport Endpoint Lacks Bech32 Checksum,
Length & key_hex Binding (+ cert_entry_proof Runner Schema Omissions), While
Confirming Step 7b Pre-Schema Safety, UTF-16 Sorting, 5000-Digit Bounds,
Ed25519 Prime-Order/R=O, Recursive Negation-Pair Dedup, P-256 Low-S, SSHSIG
Namespace, & X25519 Low-Order Defenses in tools/.

Citations:
  - spec/SPEC-01-wire-and-crypto.md §7 Step 9b.2 Branch (2b) (L235)
  - schemas/runner-contract.schema.json cert_entry_proof (L4085-4159)
  - tools/seallink_verifier.py _AGE_RECIPIENT_RE (L361), _validate_transport_endpoint (L391-392)
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import seallink_ref as sl
import seallink_verifier as sv

NOW = 1_770_000_000
TIP = 750_000


def _bh(h: int) -> str:
    return sl.sha256(f"h08-blk-{h}".encode("utf-8")).hex()


def main() -> None:
    assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"
    v = sv.Tier1Verifier(require_jsonschema=True)
    net, genesis = v.pinned_network, v.pinned_genesis

    blks = {_bh(h): h for h in range(TIP - 3000, TIP + 1)}
    btimes = {str(h): (NOW - 300) - (TIP - h) * 600 for h in range(TIP - 3000, TIP + 1)}
    owner_sk = sl.deterministic_privkey("poc-h08-owner")
    owner_pol = {"kind": "key", "pk": sl.compressed_pubkey(owner_sk)}
    grant_sk = sl.deterministic_privkey("poc-h08-grant")
    grant_pk = sl.xonly_pubkey(grant_sk)
    reg = {"txid": sl.sha256(b"poc-h08-reg").hex(), "vout": 0}
    iss_pin = {"name": "id/alice", "registration": reg, "owner_policy": owner_pol}

    nrec = sv.make_name_history("id/alice", reg, owner_pol, {"link": {"grant": grant_pk}}, first_height=748000, update_height=749000)
    for u in nrec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = btimes[str(uh)]

    chain = sv.ChainView(
        {
            "network": net,
            "genesis": genesis,
            "tip_height": TIP,
            "tip_hash": _bh(TIP),
            "tip_header_time": NOW - 60,
            "tip_first_sight": NOW - 30,
            "now": NOW,
            "clock_watermark": NOW - 100,
            "tip_median_time_past": NOW - 300,
            "credible_utc_interval": [NOW - 10, NOW + 10],
            "best_header_height": TIP,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "observation_bracket": {
                "consistent": True,
                "start": {"height": TIP, "hash": _bh(TIP)},
                "end": {"height": TIP, "hash": _bh(TIP)},
            },
            "comparison_peers": [
                {"id": "p1", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
                {"id": "p2", "height": TIP, "hash_at_tip": _bh(TIP), "healthy": True},
            ],
            "blocks": blks,
            "block_times": btimes,
            "names": {"id/alice": nrec},
            "txs": {},
            "utxos": {},
            "manifests": {},
        }
    )

    # --- Positive Exploit 1: Invalid non-Bech32 age endpoint ('age1b', 'age1invalidbech32bio1') & unbound key_hex ADMITTED ---
    x25519_pk = "02" * 32
    assert sl.is_valid_x25519_pubkey(x25519_pk)
    for idx, bad_age in enumerate(("age1b", "age1invalidbech32bio1"), 1):
        p = {
            "type": "seallink-statement/1",
            "network": net,
            "genesis": genesis,
            "issuer": iss_pin,
            "statement_kind": "transport-binding",
            "subject": {"transport": "age", "endpoint": bad_age, "key_alg": "x25519", "key_hex": x25519_pk},
            "seq": 1,
            "not_before": NOW - 3600,
            "not_after": NOW + 3600,
        }
        env = {
            "payload": p,
            "signatures": {"policy": {"m": 1, "pks": [grant_pk]}, "sigs": [{"pk": grant_pk, "sig": sl.schnorr_sign(sl.signing_digest(p), grant_sk)}]},
        }
        j = sv.FencedJournal(f"a{idx}" * 32, chain_scope=(net, genesis))
        res = v.verify_statement(env, chain, journal=j, trust_root_pin=iss_pin)
        assert res.verdict == "ADMIT", f"Expected invalid age endpoint {bad_age!r} ADMIT, got {res}"
    print("PASS [positive-1]: End-to-end verify_statement ADMITS transport='age' with non-Bech32/short/unbound endpoints 'age1b' and 'age1invalidbech32bio1'")

    # --- Positive Finding 2: runner-contract.schema.json cert_entry_proof omits enabled_modules / allow_localhost_fido2 / local_host_id ---
    rc = json.loads(Path("schemas/runner-contract.schema.json").read_text(encoding="utf-8"))
    cep_props = None
    for branch in rc["$defs"]["SecurityCase"]["allOf"]:
        if branch.get("if", {}).get("properties", {}).get("runner", {}).get("const") == "cert_entry_proof":
            cep_props = set(branch["then"]["properties"]["inputs"]["properties"].keys())
            break
    assert cep_props is not None
    assert not ({"enabled_modules", "allow_localhost_fido2", "local_host_id"} & cep_props)
    print("PASS [positive-2]: runner-contract.schema.json SecurityCase(runner='cert_entry_proof').inputs omits enabled_modules, allow_localhost_fido2, and local_host_id")

    # --- Negative Controls: Verify all other H-08 wire/crypto edge probes are cleanly defended in tools/ ---
    v_core = sv.Tier1Verifier(require_jsonschema=True, enabled_modules=frozenset({"core"}))
    # 1) Step 7b pre-schema malformed inputs never crash -> WIRE_MEMBER
    assert v_core.verify_wire_bytes(b'{"body":{"reservations":["bad"]},"kind":"reservation","type":"seallink-journal-entry/1"}') == (False, "WIRE_MEMBER")
    assert v_core.verify_wire_bytes(b'{"body":"bad","kind":"nonce","type":"seallink-journal-entry/1"}') == (False, "WIRE_MEMBER")
    assert v_core.verify_wire_bytes(b'{"payload":{"settlements":[123],"type":"seallink-receipt/1"}}') == (False, "WIRE_MEMBER")
    # 2) UTF-16 sorting & 5000-digit int
    assert sl.jcs_validate('{"\uE000":1,"\U0001F600":2}'.encode("utf-8")) == (False, "WIRE_NOT_CANONICAL")
    assert sl.validate_predicate({"in": ["\uE000", "\U0001F600"]}) is False
    assert sl.jcs_validate(b'{"a":' + b"9" * 5000 + b"}") == (False, "WIRE_NUMBER")
    # 3) Ed25519 mixed-order A & forged R=O
    seed = sl.deterministic_ed25519_seed("poc-h08-ed")
    pk_ed = sl.ed25519_pubkey(seed)
    pt_ed = sl._ed_decode_point(bytes.fromhex(pk_ed))
    mixed_pk = sl._ed_encode_point(sl._ed_add(pt_ed, (0, sl._ED_P - 1, 1, 0))).hex()
    assert sl.is_valid_ed25519_pubkey(mixed_pk) is False
    msg32 = sl.sha256(b"poc-h08-msg")
    h_sk = hashlib.sha512(seed).digest()
    a_s = (int.from_bytes(h_sk[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    R_id = sl._ed_encode_point(sl._ED_ID)
    k_c = int.from_bytes(hashlib.sha512(R_id + bytes.fromhex(pk_ed) + msg32).digest(), "little") % sl._ED_L
    sig_r0 = (R_id + ((k_c * a_s) % sl._ED_L).to_bytes(32, "little")).hex()
    assert sl.ed25519_verify(msg32, pk_ed, sig_r0) is False
    # 4) Recursive P-256 negation-pair in grant.payload.recipient.threshold -> WIRE_SIGNATURE
    p256_sk = sl.deterministic_p256_privkey("poc-h08-p256")
    p256_pk = sl.p256_compressed_pubkey(p256_sk)
    p256_neg = ("03" if p256_pk.startswith("02") else "02") + p256_pk[2:]
    gp_neg = {
        "type": "seallink-grant/1",
        "network": net,
        "genesis": genesis,
        "issuer": {**iss_pin, "role_policy": {"m": 1, "pks": [grant_pk]}},
        "executor": {"name": "id/exec", "key": sl.xonly_pubkey(sl.deterministic_privkey("poc-h08-exec"))},
        "recipient": {"mode": "group", "threshold": {"alg": "p256", "m": 2, "pks": sorted([p256_pk, p256_neg])}},
        "capabilities": [{"action": "mail/list", "target": "mailbox:id/alice:inbox"}],
        "revocation": {"mode": "window_only"},
        "recent_block": _bh(749995),
        "not_before_height": 749995,
        "not_after_height": 750005,
    }
    g_neg = {"payload": gp_neg, "signatures": {"policy": {"m": 1, "pks": [grant_pk]}, "sigs": [{"pk": grant_pk, "sig": sl.schnorr_sign(sl.signing_digest(gp_neg), grant_sk)}]}}
    assert v.verify_wire_bytes(sl.jcs_encode(g_neg)) == (False, "WIRE_SIGNATURE")
    # 5) P-256 high-S & ssh-ed25519 cross-namespace & X25519 low-order
    p256_sig = sl.p256_sign_low_s(msg32, p256_sk)
    assert sl.p256_verify_low_s(msg32, p256_pk, p256_sig[:64] + f"{(sl._P256_N // 2) + 1:064x}") is False
    def _ss(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b
    wrong_ns = b"SSHSIG" + _ss(b"seallink-rc-attestation-v1") + _ss(b"") + _ss(b"sha512") + _ss(hashlib.sha512(msg32).digest())
    assert sl.ssh_ed25519_verify(msg32, pk_ed, sl.ed25519_sign(wrong_ns, seed)) is False
    assert sl.is_valid_x25519_pubkey("00" * 32) is False
    print("PASS [negative-control]: Step 7b non-dict safety, UTF-16 sorting, 5000-digit int, Ed25519 subgroup/R=O, grant negation-pair WIRE_SIGNATURE, P-256 low-S, SSHSIG namespace, & X25519 low-order all defended cleanly")


if __name__ == "__main__":
    main()
