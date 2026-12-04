"""Shared helpers for the `wire` slice PoCs (draft.20 cold pre-rc1 review).

Read-only with respect to the repository: imports tools/seallink_ref.py + tools/seallink_verifier.py and builds
maximal schema-valid objects in memory. Nothing is written into the repo.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys

sys.dont_write_bytecode = True


def find_repo(argv=None) -> str:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--repo", default=None)
    args, _ = ap.parse_known_args(argv)
    if args.repo:
        return os.path.abspath(args.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while d != os.path.dirname(d):
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("cannot locate repo root (tools/seallink_verifier.py); pass --repo")


REPO = find_repo()
os.environ["SEALLINK_ROOT"] = REPO
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

REG = sv.registered_types()
U53 = 9007199254740991
VOUT_MAX = 4294967295
MAX_NET = "x" + "a" * 30 + ":" + "a" * 32  # Network pattern [a-z][a-z0-9-]{1,30}:[a-z0-9][a-z0-9._-]{0,31}, maxLength 64
assert len(MAX_NET) == 64


def H(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


_SK: dict[str, bytes] = {}


def sk(label: str) -> bytes:
    if label not in _SK:
        _SK[label] = sl.deterministic_privkey(label)
    return _SK[label]


def xonly(label: str) -> str:
    return sl.xonly_pubkey(sk(label))


def comp(label: str) -> str:
    return sl.compressed_pubkey(sk(label))


def max_name(tag: str = "a") -> str:
    """NameStr: ^[a-z0-9][a-z0-9./_-]{0,254}$, maxLength 255."""
    return ("id/" + tag * 252)[:255]


def outpoint(tag: str, vout: int = VOUT_MAX) -> dict:
    return {"txid": H("txid:" + tag), "vout": vout}


def multisig(n: int, tag: str, m: int | None = None) -> dict:
    """OwnerScriptPolicy / ScriptPolicy multisig (maxItems 15)."""
    return {"kind": "multisig", "m": m or n, "pks": sorted(comp(f"{tag}:{i}") for i in range(n))}


def branch_ms(n: int, tag: str, m: int | None = None) -> dict:
    """BranchKeySpec compact multisig (2 <= n <= 5)."""
    return {"m": m or n, "pks": sorted(comp(f"{tag}:{i}") for i in range(n))}


def role_policy(n: int, tag: str):
    sks = [sk(f"{tag}:{i}") for i in range(n)]
    return {"m": n, "pks": sorted(sl.xonly_pubkey(k) for k in sks)}, sks


def issuer_pin(n: int, *, name: str | None = None, owner_n: int = 15, tag: str = "iss"):
    """RoleIssuerPin {name, registration, owner_policy, role_policy}; maximal when name=255 chars, owner_n=15, n=32."""
    pol, sks = role_policy(n, tag + ":role")
    own = multisig(owner_n, tag + ":own") if owner_n > 1 else {"kind": "key", "pk": comp(tag + ":own:0")}
    return {"name": name or max_name("i"), "registration": outpoint(tag + ":reg"), "owner_policy": own, "role_policy": pol}, sks


def size(obj) -> int:
    return len(sl.jcs_encode(obj))


def obj_type(obj) -> str:
    return obj["payload"]["type"] if "payload" in obj else obj["type"]


def schema_err(obj):
    return sv.validate_against_schema(REG[obj_type(obj)]["schema"], obj)


def wire(obj, modules=None):
    """Run the reference SPEC-01 §7 pipeline (Tier1Verifier.verify_wire_bytes) on the canonical bytes."""
    v = sv.Tier1Verifier(enabled_modules=modules if modules is not None else sv.ALL_OPTIONAL_MODULES)
    ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    return "OK" if ok else res


def cap(t: str) -> int:
    return REG[t]["max_bytes"]


# ---------------------------------------------------------------- builders (all schema-valid; checked by callers)

def end_max(n=32, net=MAX_NET, name=None, owner_n=15):
    iss, sks = issuer_pin(n, name=name, owner_n=owner_n)
    p = {"type": "seallink-end/1", "network": net, "genesis": H("g"), "origin_id": H("o"), "issuer": iss,
         "status_prev_outpoint": outpoint("sp"), "reason": "dematerialization", "basis_sha256": H("b"), "issued_at": U53}
    return sl.sign_envelope(p, sks)


def revocation_max(n=32, net=MAX_NET, name=None, owner_n=15):
    iss, sks = issuer_pin(n, name=name, owner_n=owner_n)
    p = {"type": "seallink-log-revocation/1", "network": net, "genesis": H("g"), "role": "notary", "issuer": iss,
         "log_id": H("l"), "denial_key": "target:" + H("t") + "|*", "state_seq": U53, "prev_record_id": H("p"),
         "reason_code": "r" * 64, "issued_at": U53}
    return sl.sign_envelope(p, sks)


def reinstatement_max(n=32, net=MAX_NET, name=None, owner_n=15):
    iss, sks = issuer_pin(n, name=name, owner_n=owner_n)
    p = {"type": "seallink-log-reinstatement/1", "network": net, "genesis": H("g"), "role": "notary", "issuer": iss,
         "log_id": H("l"), "denial_key": "target:" + H("t") + "|*", "state_seq": U53, "prev_record_id": H("p"),
         "reason_code": "r" * 64, "issued_at": U53}
    return sl.sign_envelope(p, sks)


def checkpoint(n=32, net=MAX_NET, name=None, owner_n=15, terminal=True, tag="cp"):
    """seallink-log-checkpoint/1; terminal=True adds the handover_next_* members (largest variant)."""
    iss, sks = issuer_pin(n, name=name, owner_n=owner_n, tag=tag)
    p = {"type": "seallink-log-checkpoint/1", "network": net, "genesis": H("g"), "role": "release", "issuer": iss,
         "log_id": H(tag + "l"), "genesis_seal_outpoint": outpoint(tag + "gs"), "seq": U53, "prev_checkpoint_id": H(tag + "pc"),
         "predecessor_log_id": H(tag + "pl"), "prev_log_outpoint": outpoint(tag + "plo"), "batch_count": 65536,
         "cumulative_entries_count": U53, "batch_root": H("br"), "denials_root": H("dr"), "checkpoints_root": H("cr")}
    if terminal:
        p.update({"terminal": True, "handover_next_vout": 1, "handover_next_policy": multisig(15, tag + "hnp")})
    else:
        p.update({"terminal": False, "next_log_vout": 1, "next_log_policy": multisig(15, tag + "nlp")})
    return sl.sign_envelope(p, sks)


def guardian_appointed(n=32, net=MAX_NET):
    """seallink-guardian/1 (appointed) with the SPEC-04 policy shapes: pending = guardian_slot_pending, active = either_of_2."""
    iss, sks = issuer_pin(n)
    disposer, challenger, gseal = branch_ms(5, "disp"), branch_ms(5, "chal"), comp("gseal")
    pending = {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 65535,
               "keys": {"disposer": disposer, "challenger": challenger, "guardian": gseal}}
    active = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(gseal, disposer)}
    p = {"type": "seallink-guardian/1", "network": net, "genesis": H("g"), "activation_mode": "appointed", "origin_id": H("o"),
         "issuer": iss, "slot": 8, "revision": U53,
         "guardian": {"name": max_name("g"), "registration": outpoint("greg"), "owner_policy": multisig(15, "gown")},
         "prev_outpoint": outpoint("prev"), "pending_vout": VOUT_MAX, "pending_policy": pending, "active_policy": active,
         "term": {"mode": "calendar", "not_after_unix": U53, "ceiling_height": U53}, "effective_delay_blocks": 65535}
    return sl.sign_envelope(p, sks)


def capacity_max(n=32, net=MAX_NET):
    iss, sks = issuer_pin(n)
    p = {"type": "seallink-capacity/1", "network": net, "genesis": H("g"), "origin_id": H("o"), "issuer": iss,
         "status_prev_outpoint": outpoint("sp"), "next_status_vout": VOUT_MAX, "next_status_policy": multisig(15, "nsp"),
         "subject_new_owner_policy": multisig(15, "snop"), "basis_sha256": H("b"), "issued_at": U53}
    return sl.sign_envelope(p, sks)


def member_entry_max(net=MAX_NET, seal_n=15, roles_n=16):
    roles = sorted(("r%02d" % i) + "a" * 61 for i in range(roles_n))  # RoleTag ^[a-z0-9][a-z0-9._-]{0,63}$
    seal_pol = multisig(seal_n, "mseal") if seal_n > 1 else {"kind": "key", "pk": comp("mseal")}
    return {"type": "seallink-member-entry/1", "network": net, "owner": max_name("o"), "salt": H("s"), "name": max_name("m"),
            "registration": outpoint("reg"), "owner_policy": multisig(15, "mown"), "roles": roles,
            "seal": {"txid": H("seal"), "vout": VOUT_MAX, "script_policy": seal_pol}}


def _approvals(n_slots=8, n_keys=32):
    out = []
    for s in range(1, n_slots + 1):
        out.append({"slot": s, "revision": U53, "guardian_name": ("id/g%d" % s + "x" * 300)[:255],
                    "signers": [sk(f"ward:slot{s}:k{i}") for i in range(n_keys)]})
    return out


def _ward_ctx(ev="contract_assent"):
    return {"origin_id": H("origin"), "ward_name": max_name("w"), "revision": U53, "event_class": ev}


def ward_assent(n_slots=8, n_keys=32, net=MAX_NET):
    p = {"type": "seallink-assent/1", "network": net, "genesis": H("g"), "target_type": "seallink-guardian/1", "target_id": H("t"),
         "party_id": "p" * 64, "party_role": "\U0001F512" * 64, "party_name": max_name("p"), "guardian_context": _ward_ctx(),
         "issued_at": U53, "expires_at": U53, "nonce": H("n")}
    return sl.sign_guardian_envelope(p, _approvals(n_slots, n_keys))


def ward_termination(n_slots=8, n_keys=32, net=MAX_NET):
    p = {"type": "seallink-termination/1", "network": net, "genesis": H("g"), "contract_id": H("c"),
         "termination_branch": "both_together", "reason": "\U0001F512" * 2048, "verdict_id": H("v"),
         "guardian_context": _ward_ctx(), "issued_at": U53}
    return sl.sign_guardian_envelope(p, _approvals(n_slots, n_keys))


SESSION_OPEN_PAYLOAD = {  # smallest schema-valid shape seen in vectors/security-conformance.json
    "executor": {"key": "a38554a5aa41c91719f6ccf24dab77079c6fd7c083d1830f65828299504a2d99", "name": "id/mail-host-a"},
    "exp": 1795223610, "genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "iat": 1795220010,
    "network": "main", "nonce": "5b3164e7108e4464b3eb67b8567b3992851edc2cead17b1f75395085278f0dc6", "op": "open",
    "proof_path": [{"grant_id": "ac307fc04c769bff3bd8f44aa4c2a1535498eadeb1cf79f63179393b77c5992e",
                    "issuance_txid": "33425504179ee36cecd2de7261e4951d1f7b208afc1f823237df169f15bbc193"}],
    "quotas": [], "slot_binding": "tls-6", "type": "seallink-session-open/1"}


def device_signed(payload: dict, n: int, alg: str, rp_id: str = "auth.example.org"):
    if alg == "bip340":
        sks = [sk(f"dev:{i}") for i in range(n)]
    elif alg in ("p256", "fido2-es256"):
        sks = [sl.deterministic_p256_privkey(f"dev:{i}") for i in range(n)]
    else:
        sks = [sl.deterministic_ed25519_seed(f"dev:{i}") for i in range(n)]
    kw = {"rp_id": rp_id} if alg.startswith("fido2") else {}
    return sl.sign_envelope(dict(payload), sks, alg=alg, **kw)
