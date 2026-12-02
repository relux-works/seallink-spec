#!/usr/bin/env python3
"""
SealLink v1.0 Executable Pure-Python Reference Verifier Core.

Implements the normative verification state machines of SPEC-01 through SPEC-07
and PROFILE-mail-v1 / PROFILE-agent-v1 over a declarative in-memory ChainView
(deriving history, authorship, expiry, witness profile W, single-use branch,
0x0a/0x0b/0x10 frames, and handover transfers directly from structured records)
and a stateful hash-chained FencedJournal.

CRITICAL DESIGN PROPERTIES:
  1. Computes every verdict, refusal code, receipt outcome, and journal
     hash-chain delta strictly from protocol inputs and chain/journal state.
     NEVER reads any `expected_*` field from test vectors.
  2. Enforces Draft 2020-12 closed schemas (including profile action argument
     schemas) inside the wire ingress pipeline.
  3. Binds every signed protocol object (including origin/1, guardian/1,
     guardian-roster/1, capacity/1, end/1, and migration/1) to its
     authoritative on-chain role policy or manifest key (SL-WIRE-013 item 4).
"""

from __future__ import annotations

import copy
import hmac
import ipaddress
import json
import re
import secrets
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import seallink_ref as sl

ROOT = Path(__file__).resolve().parent.parent

# Load standard action profiles authoritatively from registry/actions.json (B-8, R3 M6)
def _load_action_profiles() -> dict[str, dict[str, Any]]:
    raw = json.loads((ROOT / "registry" / "actions.json").read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for entry in raw.get("actions", []):
        out[entry["action"]] = copy.deepcopy(entry)
    return out


def _load_refusal_codes() -> frozenset[str]:
    raw = json.loads((ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    return frozenset(entry["code"] for entry in raw.get("codes", []))


ACTION_PROFILES: dict[str, dict[str, Any]] = _load_action_profiles()
REGISTERED_REFUSAL_CODES: frozenset[str] = _load_refusal_codes()
LOCATOR_ALLOWED_SCHEMES = sl.LOCATOR_ALLOWED_SCHEMES
LOCATOR_FORBIDDEN_SCHEMES = sl.LOCATOR_FORBIDDEN_SCHEMES
_is_public_locator_host = sl.is_public_locator_host
_split_authority_host_port = sl.split_authority_host_port
_validate_locator_uri_step9b = sl.validate_locator_uri

_FORBIDDEN_EXPORT_MEDIA_TYPES = frozenset({
    "application/x-pem-file",
    "application/pkcs8",
    "application/x-pkcs12",
    "application/x-x509-key",
    "application/vnd.seallink.secret",
})
_FORBIDDEN_EXPORT_DIR_SEGMENTS = frozenset({".seallink", "seallink-secrets", "secrets", "keys"})
_FORBIDDEN_EXPORT_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env")


def _is_forbidden_export_item(item: dict[str, Any]) -> bool:
    """Normalized execution-credential export blocklist matching SPEC-07 §2.1 strictly (L3-40, L3-41)."""
    mt = str(item.get("media_type", "")).split(";", 1)[0].strip().lower()
    if mt in _FORBIDDEN_EXPORT_MEDIA_TYPES:
        return True
    raw_p = item.get("path", "")
    if not isinstance(raw_p, str):
        return True
    # Normalize slashes/backslashes, dot segments, and trailing dots/spaces on segments (L3-40)
    # (C0/DEL/C1 control characters are already forbidden unconditionally by I-JSON sl.jcs_encode!)
    norm_p = raw_p.strip().replace("\\", "/")
    raw_segs = [s.strip() for s in norm_p.split("/") if s.strip() not in ("", ".")]
    if not raw_segs or any(s == ".." for s in raw_segs):
        return True
    segs = [s.rstrip(".").lower() if s not in (".", "..") else s for s in raw_segs]
    if any(not s for s in segs):
        return True
    # Check EVERY directory segment against reserved secret directory names (not just top-level prefix!)
    if any(seg in _FORBIDDEN_EXPORT_DIR_SEGMENTS for seg in segs[:-1]):
        return True
    base = segs[-1]
    if base == ".env" or base.startswith(".env.") or base.endswith(_FORBIDDEN_EXPORT_EXTENSIONS):
        return True
    return False

_REGISTERED_TYPES_CACHE: dict[str, dict[str, Any]] | None = None
_SCHEMA_REGISTRY_STATE: dict[str, Any] | None = None


def registered_types() -> dict[str, dict[str, Any]]:
    global _REGISTERED_TYPES_CACHE
    if _REGISTERED_TYPES_CACHE is None:
        reg = json.loads((ROOT / "registry" / "object-types.json").read_text(encoding="utf-8"))
        _REGISTERED_TYPES_CACHE = {e["type"]: e for e in reg["types"]}
    return _REGISTERED_TYPES_CACHE


def _init_schema_store() -> dict[str, Any]:
    global _SCHEMA_REGISTRY_STATE
    if _SCHEMA_REGISTRY_STATE is not None:
        return _SCHEMA_REGISTRY_STATE
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        _SCHEMA_REGISTRY_STATE = {"available": False, "validators": {}}
        return _SCHEMA_REGISTRY_STATE

    resources = []
    id_by_name: dict[str, str] = {}
    docs_by_uri: dict[str, dict[str, Any]] = {}
    for sp in sorted((ROOT / "schemas").glob("*.schema.json")):
        sdoc = json.loads(sp.read_text(encoding="utf-8"))
        uri = sdoc.get("$id", f"https://seallink.org/schemas/{sp.name}")
        id_by_name[sp.name] = uri
        docs_by_uri[uri] = sdoc
        resources.append((uri, Resource.from_contents(sdoc, default_specification=DRAFT202012)))
    registry = Registry().with_resources(resources)
    _SCHEMA_REGISTRY_STATE = {
        "available": True,
        "registry": registry,
        "id_by_name": id_by_name,
        "docs_by_uri": docs_by_uri,
        "validator_cls": Draft202012Validator,
        "validators": {},
    }
    return _SCHEMA_REGISTRY_STATE


def jsonschema_available() -> bool:
    return bool(_init_schema_store()["available"])


def validate_against_schema(schema_ref: str, obj: Any, *, require_jsonschema: bool = True) -> str | None:
    """Validate `obj` against a closed Draft 2020-12 schema ref (SPEC-01 §7 Step 8: ANY schema failure -> WIRE_MEMBER)."""
    store = _init_schema_store()
    if not store["available"]:
        assert not require_jsonschema, "jsonschema package is required for Draft 2020-12 schema enforcement"
        return None
    val = store["validators"].get(schema_ref)
    if val is None:
        if "#" in schema_ref:
            spath, ptr = schema_ref.split("#", 1)
            base_uri = store["id_by_name"][Path(spath).name]
            sub = {"$ref": f"{base_uri}#{ptr}"}
        else:
            base_uri = store["id_by_name"][Path(schema_ref).name]
            sub = {"$ref": base_uri}
        val = store["validator_cls"](sub, registry=store["registry"])
        store["validators"][schema_ref] = val
    return "WIRE_MEMBER" if next(val.iter_errors(obj), None) is not None else None


def _outpoint_key(op: dict[str, Any]) -> str:
    return f"{op['txid']}:{op['vout']}"


def _name_pin_equal(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
    """Exact NamePin equality (name, registration, compiled scriptPubKey of owner_policy) (Decision 4, L-4, B-14, L5-L15)."""
    if not isinstance(a, dict) or not isinstance(b, dict) or a.get("name") != b.get("name") or a.get("registration") != b.get("registration"):
        return False
    return sl.compile_script_policy(a["owner_policy"])[0] == sl.compile_script_policy(b["owner_policy"])[0]


def _same_actor_reg(a: dict[str, Any] | None, b: dict[str, Any] | None) -> bool:
    """Cross-height actor identity equality on (name, registration) surviving routine cold owner_policy rotation (SL-CONT-012)."""
    return isinstance(a, dict) and isinstance(b, dict) and a.get("name") == b.get("name") and a.get("registration") == b.get("registration")


def _normalize_policy(p: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"m": p["m"], "pks": list(p["pks"])}
    if "alg" in p and p["alg"] != "bip340":
        out["alg"] = p["alg"]
    if "rp_id" in p:
        out["rp_id"] = p["rp_id"]
    return out


_PRESENCE_RANK: dict[str | None, int] = {
    None: 0,
    "none": 0,
    "declared": 1,
    "up": 2,
    "uv": 3,
}


def _role_entry_canonical_hash(entry: Any) -> str | None:
    """Canonical SHA-256 policy hash for link.<role> treating 64-hex K and {"p": SHA256(JCS({"m":1,"pks":[K]}))} as semantically identical."""
    if isinstance(entry, str):
        return sl.sha256(sl.jcs_encode({"m": 1, "pks": [entry]})).hex()
    if isinstance(entry, dict) and isinstance(entry.get("p"), str):
        return entry["p"]
    return None


def _parse_service_origin(service_id: str, *, allow_http_localhost: bool = False) -> tuple[str | None, str, int | None] | None:
    """Parse strict ASCII (scheme|None, host, port|None) from service_id (https://..., bare host[:port], or http://localhost[:port]) (SPEC-01 §4.1, D18-H01)."""
    if not isinstance(service_id, str) or not service_id:
        return None
    scheme: str | None = None
    if service_id.startswith("https://"):
        scheme = "https"
        authority = service_id[8:].split("/", 1)[0]
    elif allow_http_localhost and service_id.startswith("http://"):
        scheme = "http"
        authority = service_id[7:].split("/", 1)[0]
    elif "://" in service_id or any(ch in service_id for ch in "/?#\\@"):
        return None
    else:
        authority = service_id
    if not authority or any(ch in authority for ch in "?#\\@"):
        return None
    port: int | None = None
    if ":" in authority:
        parts = authority.split(":")
        if len(parts) != 2:
            return None
        host, port_s = parts
        if not port_s.isascii() or not port_s.isdigit() or port_s.startswith("0"):
            return None
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
    else:
        host = authority
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
    host_l = host.lower()
    if not sl.is_valid_rp_id(host_l):
        return None
    if scheme == "http" and host_l != "localhost":
        return None
    return scheme, host_l, port


def _parse_service_host(service_id: str, *, allow_http_localhost: bool = False) -> str | None:
    """Parse strict ASCII hostname from service_id (SPEC-01 §4.1, D18-H01)."""
    parsed = _parse_service_origin(service_id, allow_http_localhost=allow_http_localhost)
    return parsed[1] if parsed is not None else None


def _service_expected_origin_entry(service_id: str, *, allow_http_localhost: bool = False) -> str | None:
    """Derive exact expected_hosts entry preserving scheme and effective port from service_id (D18-H01)."""
    parsed = _parse_service_origin(service_id, allow_http_localhost=allow_http_localhost)
    if parsed is None:
        return None
    scheme, host_l, port = parsed
    if scheme is not None and port is not None:
        return f"{scheme}://{host_l}:{port}"
    if port is not None:
        return f"{host_l}:{port}"
    return host_l


def _rp_id_matches_service(rp_id: str, service_id: str) -> bool:
    """Verify strict RFC-1035 FIDO2 rp_id matches or is a suffix domain of service_id (rejecting *.localhost, SPEC-01 §4.1, D18-H01)."""
    host_l = _parse_service_host(service_id, allow_http_localhost=(rp_id == "localhost"))
    if host_l is None:
        return False
    return sl.is_valid_rp_id(rp_id) and (host_l == rp_id or (rp_id != "localhost" and host_l.endswith("." + rp_id)))


def _statement_subject_scope_key(sp: dict[str, Any]) -> str:
    """Per-statement_kind canonical immutable subject scope key for anti-rollback seq tracking (SPEC-03 §3.1, D17-H08, D18-M05)."""
    skind = sp["statement_kind"]
    subj = sp["subject"]
    if skind == "transport-binding":
        scope_obj: Any = {"transport": subj["transport"]}
        if "endpoint" in subj:
            scope_obj["endpoint"] = subj["endpoint"]
    elif skind == "identity-link":
        peer = subj["peer"]
        scope_obj = {
            "peer_name": peer["name"],
            "peer_registration": peer["registration"],
            "relation": subj["relation"],
        }
    elif skind == "profile-section":
        scope_obj = {"section_kind": subj["section_kind"]}
    elif skind == "config-section":
        scope_obj = {"host_id": subj["host_id"], "section": subj["section"]}
    elif skind == "root-rotate":
        scope_obj = {"host_id": subj["host_id"]}
    elif skind == "root-cancel":
        scope_obj = {"host_id": subj["host_id"], "override_id": subj["override_id"]}
    elif skind in ("migration-accept", "migration-fence"):
        scope_obj = {"migration_id": subj["migration_id"]}
    else:
        scope_obj = subj
    return sl.sha256(sl.jcs_encode({"scope": scope_obj, "statement_kind": skind})).hex()


def _recipient_expected_policy(rcpt: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Derive expected DeviceThresholdPolicy and optional canonical FIDO2 presence from grant.recipient(key|group)."""
    if rcpt["mode"] == "key":
        pol: dict[str, Any] = {"m": 1, "pks": [rcpt["key"]]}
        if "alg" in rcpt:
            pol["alg"] = rcpt["alg"]
        if "rp_id" in rcpt:
            pol["rp_id"] = rcpt["rp_id"]
        return pol, rcpt.get("presence")
    return rcpt["threshold"], rcpt.get("presence")


def _policy_sha256(p: dict[str, Any]) -> str:
    return sl.sha256(sl.jcs_encode(_normalize_policy(p))).hex()


def _closure_subject_key(subject: dict[str, Any], cause: str | None = None) -> str:
    sk = subject.get("subject_kind")
    if sk in ("grant", "contract", "credential", "origin"):
        return f"{sk}:{subject['subject_id']}"
    if sk == "seal":
        return f"seal:{_outpoint_key(subject['outpoint'])}"
    if sk == "row":
        return f"row:{subject['grant_id']}:{subject['ordinal']}"
    if sk == "role":
        c_part = f"{cause}:" if cause else ""
        return f"role:{c_part}{subject['name']}:{_outpoint_key(subject['registration'])}:{subject['role']}:{subject['policy_sha256']}"
    if sk == "guardian_slot":
        return f"guardian_slot:{subject['origin_id']}:{subject['slot']}:{_outpoint_key(subject['outpoint'])}"
    if sk == "log":
        return f"log:{subject['log_id']}"
    return str(subject)


def _is_opaque_user_map(key: str, parent_key: str | None, root_type: str | None) -> bool:
    """Return True for schema-defined open user-keyed maps skipped by Step 9a/9b recursive scans (SPEC-01 §7)."""
    if key == "where":
        return True
    if key == "params" and parent_key == "artifact_identity":
        return True
    if root_type == "seallink-card/1" and key == "avatars":
        return True
    if root_type == "seallink-credential/1" and key in ("claims", "claim_commitments"):
        return True
    if root_type == "seallink-invocation/1" and key == "arguments":
        return True
    if root_type == "seallink-origin/1" and key == "identity_commitments":
        return True
    return False


def _uses_webauthn_fido2(obj: Any, parent_key: str | None = None, root_type: str | None = None) -> bool:
    """Step 9a detector: return True iff `obj` uses any construct gated by optional module `webauthn-fido2` (SPEC-01 §7)."""
    if isinstance(obj, list):
        return any(_uses_webauthn_fido2(it, parent_key, root_type) for it in obj)
    if not isinstance(obj, dict):
        return False
    alg_v = obj.get("alg")
    auth_alg_v = obj.get("auth_alg")
    if (isinstance(alg_v, str) and alg_v in sl.FIDO2_ALGS) or (isinstance(auth_alg_v, str) and auth_alg_v in sl.FIDO2_ALGS):
        return True
    pres_v = obj.get("presence")
    min_pres_v = obj.get("min_presence")
    if (isinstance(pres_v, str) and pres_v in ("up", "uv")) or (isinstance(min_pres_v, str) and min_pres_v in ("up", "uv")):
        return True
    if parent_key == "sigs" and ("authenticator_data_hex" in obj or "client_data_hex" in obj):
        return True
    for k, v in obj.items():
        if _is_opaque_user_map(k, parent_key, root_type):
            continue
        if _uses_webauthn_fido2(v, k, root_type):
            return True
    return False


_CURVE_VALIDATORS: dict[str, Any] = {
    "bip340": sl.is_valid_xonly_pubkey,
    "p256": sl.is_valid_p256_compressed_pubkey,
    "ed25519": sl.is_valid_ed25519_pubkey,
    "ssh-ed25519": sl.is_valid_ed25519_pubkey,
    "fido2-es256": sl.is_valid_p256_compressed_pubkey,
    "fido2-eddsa": sl.is_valid_ed25519_pubkey,
    "x25519": sl.is_valid_x25519_pubkey,
    "secp256k1_comp": sl.is_valid_compressed_pubkey,
}
_XONLY_KEY_FIELDS = frozenset({"receipt_key", "transport_key", "moderator_key", "subject_initial_key"})
_COMP_KEY_FIELDS = frozenset({"child_seal_key", "guardian_seal_pk"})
_BRANCH_KEY_FIELDS = frozenset({"disposer_pk", "arbiter_pk", "challenger_pk"})
_BRANCH_POLICY_KEYS = frozenset({"a", "b", "arbiter", "disposer", "challenger"})


def _collect_curve_key_errors(
    obj: Any,
    parent_key: str | None = None,
    root_type: str | None = None,
) -> tuple[bool, bool, bool]:
    """Return accumulated `(bad_wire_key, bad_wire_sig, bad_script_policy)` across the entire document (SPEC-01 §7 Step 9b)."""
    if isinstance(obj, list):
        ak, asig, ascr = False, False, False
        for item in obj:
            bk, bsig, bs = _collect_curve_key_errors(item, parent_key, root_type)
            ak = ak or bk
            asig = asig or bsig
            ascr = ascr or bs
        return ak, asig, ascr
    if not isinstance(obj, dict):
        return False, False, False

    bad_key = False
    bad_sig = False
    bad_script = False
    # 1. ScriptPolicy object
    if obj.get("kind") in ("key", "multisig", "branch"):
        kind = obj["kind"]
        if kind == "key":
            pk = obj.get("pk")
            bad_key = not isinstance(pk, str) or not sl.is_valid_compressed_pubkey(pk)
        elif kind == "multisig":
            bad_key = any(not isinstance(pk, str) or not sl.is_valid_compressed_pubkey(pk) for pk in obj.get("pks", []))
        elif kind == "branch":
            keys = obj.get("keys", {})
            if isinstance(keys, dict):
                for bk_name, bv in keys.items():
                    if bk_name in _BRANCH_POLICY_KEYS:
                        if any(not sl.is_valid_compressed_pubkey(pk) for pk in sl.branch_key_spec_pks(bv)):
                            bad_key = True
                        elif not sl.is_valid_branch_key_spec(bv):
                            if isinstance(bv, str):
                                bad_key = True
                            else:
                                bad_script = True
                    elif not isinstance(bv, str) or not sl.is_valid_compressed_pubkey(bv):
                        bad_key = True
        if not bad_key and not bad_script:
            try:
                sl.compile_script_policy(obj)
            except ValueError:
                bad_script = True
        return bad_key, False, bad_script

    # 2. ThresholdPolicy / DeviceThresholdPolicy / BranchKeySpec multisig
    if "m" in obj and "pks" in obj and "kind" not in obj:
        if parent_key in _BRANCH_KEY_FIELDS:
            bad_key = any(not isinstance(pk, str) or not sl.is_valid_compressed_pubkey(pk) for pk in obj.get("pks", []))
            bad_script = (not bad_key) and (not sl.is_valid_branch_key_spec(obj))
            return bad_key, False, bad_script
        alg_p = obj.get("alg", "bip340")
        fn = _CURVE_VALIDATORS.get(alg_p) if isinstance(alg_p, str) else None
        pks = obj.get("pks", [])
        m_val = obj.get("m")
        bad_key = fn is None or not isinstance(pks, list) or any(not isinstance(pk, str) or not fn(pk) for pk in pks)
        if not bad_key:
            if not isinstance(m_val, int) or isinstance(m_val, bool) or m_val < 1 or m_val > len(pks) or pks != sorted(pks):
                bad_sig = True
        return bad_key, bad_sig, False

    # 2b. SignatureSet sigs[].pk curve validation (SPEC-01 §7 Step 9b.3, L3-62)
    if "policy" in obj and "sigs" in obj and isinstance(obj.get("policy"), dict) and isinstance(obj.get("sigs"), list):
        sig_alg = obj["policy"].get("alg", "bip340")
        sig_fn = _CURVE_VALIDATORS.get(sig_alg) if isinstance(sig_alg, str) else None
        if sig_fn is not None:
            for s_ent in obj["sigs"]:
                if isinstance(s_ent, dict) and isinstance(s_ent.get("pk"), str) and not sig_fn(s_ent["pk"]):
                    bad_key = True

    # 3. DeviceKeyCore (AuthEntry/DeviceEntry/Grant.recipient(key)/RecipientRule(exact_key)), AuthChallenge/AuthUpgrade, & transport-binding
    if "key" in obj and (
        obj.get("type") in ("seallink-auth-entry/1", "seallink-device-entry/1")
        or obj.get("mode") in ("key", "exact_key")
    ):
        alg_k = obj.get("alg", "bip340")
        fn = _CURVE_VALIDATORS.get(alg_k) if isinstance(alg_k, str) else None
        if fn is not None and isinstance(obj["key"], str) and not fn(obj["key"]):
            bad_key = True
    if "auth_alg" in obj and "auth_pubkey" in obj:
        a_alg = obj["auth_alg"]
        fn = _CURVE_VALIDATORS.get(a_alg) if isinstance(a_alg, str) else None
        if fn is not None and isinstance(obj["auth_pubkey"], str) and not fn(obj["auth_pubkey"]):
            bad_key = True
    if "key_alg" in obj and "key_hex" in obj:
        k_alg = obj["key_alg"]
        fn = _CURVE_VALIDATORS.get(k_alg) if isinstance(k_alg, str) else None
        if fn is not None and isinstance(obj["key_hex"], str) and not fn(obj["key_hex"]):
            bad_key = True

    # 4. Single named key fields & BranchKeySpec fields (skipping open user maps by schema-path; accumulate across whole tree!)
    for k, v in obj.items():
        if _is_opaque_user_map(k, parent_key, root_type):
            continue
        if k in _XONLY_KEY_FIELDS or (k == "key" and isinstance(v, str) and "alg" not in obj):
            if isinstance(v, str) and not sl.is_valid_xonly_pubkey(v):
                bad_key = True
        elif k in _COMP_KEY_FIELDS:
            if isinstance(v, str) and not sl.is_valid_compressed_pubkey(v):
                bad_key = True
        elif k in _BRANCH_KEY_FIELDS:
            if isinstance(v, str):
                if not sl.is_valid_compressed_pubkey(v):
                    bad_key = True
                continue
        bk, bsig, bs = _collect_curve_key_errors(v, k, root_type)
        bad_key = bad_key or bk
        bad_sig = bad_sig or bsig
        bad_script = bad_script or bs
    return bad_key, bad_sig, bad_script


# ============================================================================
# Declarative ChainView Construction Helpers (Derived Evidence, Zero Booleans)
# ============================================================================

_DEFAULT_SEGWIT_PK_HEX = "03d29d1f78894a22443ec52b919f79b360d6db65d12746d9338e079f098d238bc9"


def make_segwit_input(
    prev_txid: str,
    prev_vout: int,
    *,
    sighash: int = 0x01,
    witness_extra: list[str] | None = None,
    script_sig_hex: str = "",
    prevout_script_pubkey_hex: str | None = None,
) -> dict[str, Any]:
    """Construct a structured native SegWit v0 transaction input with valid BIP-66 DER ECDSA signature and prevout script binding."""
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + f"{sighash:02x}"
    wit = [sig_hex] + (list(witness_extra) if witness_extra is not None else [_DEFAULT_SEGWIT_PK_HEX])
    if prevout_script_pubkey_hex is None and len(wit) >= 2 and isinstance(wit[-1], str) and len(wit[-1]) % 2 == 0:
        try:
            tail_b = bytes.fromhex(wit[-1])
            if len(wit) == 2 and len(tail_b) == 33 and tail_b[0] in (0x02, 0x03) and sl.is_valid_compressed_pubkey(wit[-1]):
                prevout_script_pubkey_hex = (b"\x00\x14" + sl.hash160(tail_b)).hex()
            elif tail_b:
                prevout_script_pubkey_hex = (b"\x00\x20" + sl.sha256(tail_b)).hex()
        except ValueError:
            pass
    out: dict[str, Any] = {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "script_sig_hex": script_sig_hex,
        "witness": wit,
    }
    if prevout_script_pubkey_hex is not None:
        out["prevout_script_pubkey_hex"] = prevout_script_pubkey_hex
    return out


def make_single_use_spend_input(
    seal: dict[str, Any],
    branch: int,
    *,
    sighash: int = 0x01,
    script_sig_hex: str = "",
) -> dict[str, Any]:
    """Construct the exact P2WSH witness input spending a single_use_1_of_2 seal with valid BIP-66 DER signature."""
    spk, ws = sl.compile_script_policy(seal["script_policy"])
    assert ws is not None
    selector = "01" if branch == 1 else ""
    r_b = "11" * 32 if branch == 1 else "22" * 32
    s_b = "33" * 32 if branch == 1 else "44" * 32
    sig_hex = "30440220" + r_b + "0220" + s_b + f"{sighash:02x}"
    return {
        "prev_txid": seal["txid"],
        "prev_vout": seal["vout"],
        "prevout_script_pubkey_hex": spk.hex(),
        "script_sig_hex": script_sig_hex,
        "witness": [sig_hex, selector, ws.hex()],
    }


def make_guardian_csv_input(
    prev_txid: str,
    prev_vout: int,
    pending_policy: dict[str, Any],
    *,
    sequence: int | None = None,
    sighash: int = 0x01,
    script_sig_hex: str = "",
) -> dict[str, Any]:
    """Construct the exact 4-item P2WSH CSV witness input spending a guardian_slot_pending seal via <guardian>."""
    spk, ws = sl.compile_script_policy(pending_policy)
    assert ws is not None
    seq = pending_policy["delay_blocks"] if sequence is None else sequence
    sig_hex = "30440220" + ("33" * 32) + "0220" + ("44" * 32) + f"{sighash:02x}"
    return {
        "prev_txid": prev_txid,
        "prev_vout": prev_vout,
        "prevout_script_pubkey_hex": spk.hex(),
        "script_sig_hex": script_sig_hex,
        "sequence": seq,
        "witness": [sig_hex, "", "", ws.hex()],
    }


def make_name_history(
    name: str,
    registration: dict[str, Any],
    owner_policy: dict[str, Any],
    value_obj: dict[str, Any] | str,
    *,
    first_height: int = 748000,
    update_height: int = 749000,
    update_txid: str | None = None,
    first_only: bool = False,
    firstupdate_self_funded: bool | None = None,
    bad_sighash: bool = False,
    extra_updates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a structured Namecoin name update history with exact encoded prefix scripts."""
    val_bytes = value_obj.encode("utf-8") if isinstance(value_obj, str) else sl.jcs_encode(value_obj)
    spk, _ = sl.compile_script_policy(owner_policy)
    rand_b = sl.sha256(f"seallink-rand:{name}:{registration['txid']}".encode("utf-8"))[:20]
    s_first = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode("utf-8"), rand=rand_b, value=val_bytes)
    first_u: dict[str, Any] = {
        "op": "NAME_FIRSTUPDATE",
        "txid": registration["txid"],
        "vout": registration["vout"],
        "confirmed_height": first_height,
        "owner_policy": copy.deepcopy(owner_policy),
        "output_script_hex": s_first.hex(),
    }
    if firstupdate_self_funded is None:
        if not first_only:
            first_u["firstupdate_self_funded"] = True
    else:
        first_u["firstupdate_self_funded"] = bool(firstupdate_self_funded)
    updates: list[dict[str, Any]] = [first_u]
    if not first_only:
        upd_txid = update_txid or sl.sha256(f"seallink-upd1:{name}:{registration['txid']}".encode("utf-8")).hex()
        s_upd = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=val_bytes)
        updates.append({
            "op": "NAME_UPDATE",
            "txid": upd_txid,
            "vout": 0,
            "confirmed_height": update_height,
            "owner_policy": copy.deepcopy(owner_policy),
            "output_script_hex": s_upd.hex(),
            "prev_input": {
                "txid": registration["txid"],
                "vout": registration["vout"],
                "witness_policy": copy.deepcopy(owner_policy),
                "sighash_bytes": [0x81 if bad_sighash else 0x01],
            },
        })
    if extra_updates:
        for eu in extra_updates:
            prev = updates[-1]
            eu_owner = eu.get("owner_policy", prev["owner_policy"])
            eu_spk, _ = sl.compile_script_policy(eu_owner)
            eu_val = eu["value"]
            eu_val_b = eu_val.encode("utf-8") if isinstance(eu_val, str) else sl.jcs_encode(eu_val)
            s_eu = sl.encode_name_output("NAME_UPDATE", eu_spk, name=name.encode("utf-8"), value=eu_val_b)
            entry: dict[str, Any] = {
                "op": "NAME_UPDATE",
                "txid": eu["txid"],
                "vout": eu.get("vout", 0),
                "confirmed_height": eu["confirmed_height"],
                "owner_policy": copy.deepcopy(eu_owner),
                "output_script_hex": s_eu.hex(),
                "prev_input": {
                    "txid": prev["txid"],
                    "vout": prev["vout"],
                    "witness_policy": copy.deepcopy(eu.get("witness_policy", prev["owner_policy"])),
                    "sighash_bytes": list(eu.get("sighash_bytes", [0x01])),
                },
            }
            if "opreturn_hex" in eu:
                entry["opreturn_hex"] = eu["opreturn_hex"]
            updates.append(entry)
    return {"registration": copy.deepcopy(registration), "updates": updates}


def _parse_quota_uint(raw: Any) -> int:
    if not (isinstance(raw, str) and sl.UINT64_STR_RE.fullmatch(raw)):
        raise ValueError("QUOTA_EXCEEDED")
    return int(raw)


def _normalize_qkey(qk: Any) -> tuple[str, str, str, str]:
    """Canonical collision-free 4-tuple quota key (kind, resource, unit, window) (D17-B12)."""
    if isinstance(qk, (tuple, list)) and len(qk) == 4:
        return (str(qk[0]), str(qk[1]), str(qk[2]), str(qk[3]))
    if isinstance(qk, str):
        parts = qk.split("|")
        if len(parts) >= 4:
            return (parts[0], "|".join(parts[1:-2]), parts[-2], parts[-1])
    raise ValueError("WIRE_MEMBER")


def compute_quota_debit(
    action: str,
    arguments: dict[str, Any],
    quota: dict[str, Any],
    *,
    actual_message_meta: dict[str, Any] | None = None,
) -> tuple[int, int]:
    """Compute profile-driven (reserve_amount, reserve_amount) using exact integer arithmetic (registry/constraints.json, SPEC-06 §2.2, L3-22/23, L5-M04/05)."""
    kind = quota["kind"]
    if kind == "seallink/count":
        # agent/session checkpoint and halt consume 0 starts ONLY when unit == "starts" (L3-23, L5-M04)
        reserve = (
            0
            if (action == "agent/session" and arguments.get("op") in ("checkpoint", "halt") and quota.get("unit") == "starts")
            else 1
        )
    elif kind == "seallink/bytes":
        # Registry precedence: size_bytes -> max_output_bytes -> max_bytes; FAIL CLOSED if absent (no '1' fallback, L3-22, L5-M04/05)
        raw: Any = None
        for k_arg in ("size_bytes", "max_output_bytes", "max_bytes"):
            if k_arg in arguments and arguments[k_arg] is not None:
                raw = arguments[k_arg]
                break
        reserve = _parse_quota_uint(raw)
        if actual_message_meta is not None and "size_bytes" in actual_message_meta:
            actual_sz = actual_message_meta["size_bytes"]
            if isinstance(actual_sz, bool) or not isinstance(actual_sz, int) or actual_sz < 0 or reserve < actual_sz:
                raise ValueError("QUOTA_EXCEEDED")
    elif kind == "seallink/duration":
        raw_d: Any = None
        for k_arg in ("max_duration_sec", "max_wall_sec"):
            if k_arg in arguments and arguments[k_arg] is not None:
                raw_d = arguments[k_arg]
                break
        reserve = _parse_quota_uint(raw_d)
    elif kind == "seallink/tokens":
        reserve = _parse_quota_uint(arguments.get("max_tokens"))
    elif kind == "seallink/cost":
        reserve = _parse_quota_uint(arguments.get("max_cost"))
    elif kind == "seallink/coins":
        reserve = _parse_quota_uint(arguments.get("amount"))
    else:
        reserve = 1
    return reserve, reserve


@dataclass
class VerifierResult:
    verdict: str  # "ADMIT", "REFUSE", "UNCERTAIN"
    refusal_code: str | None = None
    outcome: str = "refused"  # "executed", "reserved", "refused", "uncertain"
    cached_receipt_content_addr: str | None = None
    journal_writes: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


class FencedJournal:
    """Stateful anti-rollback hash-chained journal + external CAS witness partitioned by (network, genesis) (SPEC-06 §6)."""

    def __init__(
        self,
        journal_id: str,
        *,
        external_witness: dict[str, Any] | None = None,
        write_token: int = 1,
        chain_scope: tuple[str, str] | None = None,
    ) -> None:
        self.journal_id = journal_id
        if (
            chain_scope is None
            and isinstance(external_witness, dict)
            and isinstance(external_witness.get("network"), str)
            and isinstance(external_witness.get("genesis"), str)
        ):
            chain_scope = (external_witness["network"], external_witness["genesis"])
        self.chain_scope: tuple[str, str] | None = (
            (str(chain_scope[0]), str(chain_scope[1])) if chain_scope is not None else None
        )
        self.pos = 0
        self.commitment = (
            sl.journal_commit_init(journal_id, self.chain_scope[0], self.chain_scope[1])
            if self.chain_scope is not None
            else ""
        )
        self.entries: list[dict[str, Any]] = []
        # External witness state (and optional shared CAS witness dict for multi-writer fencing, G7-11)
        self.witness_readable = True
        self.store_readable = True
        self.witness_journal_id = journal_id
        self.witness_pos = 0
        self.witness_commitment = self.commitment
        self.write_token = int(write_token)
        self.write_token_active = True
        self.external_witness: dict[str, Any] | None = external_witness
        if external_witness is not None:
            external_witness.setdefault("journal_id", journal_id)
            external_witness.setdefault("pos", 0)
            if self.chain_scope is not None:
                external_witness.setdefault("network", self.chain_scope[0])
                external_witness.setdefault("genesis", self.chain_scope[1])
                external_witness.setdefault("commitment", self.commitment)
            external_witness.setdefault("active_write_token", self.write_token)
        # Materialized indices derived from journal entries
        self.closures: dict[str, dict[str, Any]] = {}
        self.nonces: dict[tuple[str, str] | str, str] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self.receipt_store: dict[str, dict[str, Any]] = {}
        self.terminal_invocations: dict[str, dict[str, Any]] = {}
        self.unsettled_reservations: dict[str, dict[str, Any]] = {}
        self.quotas_used: dict[tuple[str, tuple[str, str, str, str], str], int] = {}
        self.quota_watermarks: dict[tuple[str, str, str, str], int] = {}
        self.manifest_heads: dict[tuple[str, str], dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.sessions_by_id: dict[str, dict[str, Any]] = {}
        self.auth_nonces: dict[str, dict[str, Any]] = {}
        self.migrations_applied: set[str] = set()
        self.log_heads: dict[str, dict[str, Any]] = {}
        self.recovery_fenced_at: int | None = None
        self.recovery_boundary_cleared: bool = True
        self._explicit_witness_commitment: bool = False
        self._staged_entry: dict[str, Any] | None = None

    def bind_chain(self, network: str, genesis: str) -> str | None:
        """Bind or verify this journal's (network, genesis) partition (SPEC-02 §1.2, SPEC-06 §6, D17-B11)."""
        scope = (network, genesis)
        if self.chain_scope is None:
            if self.pos != 0 or self.entries or self.witness_pos != 0 or self._explicit_witness_commitment:
                return "CHAIN_MISMATCH"
            if self.external_witness is not None:
                ew_net = self.external_witness.get("network")
                ew_gen = self.external_witness.get("genesis")
                if (ew_net is not None or ew_gen is not None) and (ew_net != network or ew_gen != genesis):
                    return "CHAIN_MISMATCH"
            self.chain_scope = scope
            self.commitment = sl.journal_commit_init(self.journal_id, network, genesis)
            self.witness_commitment = self.commitment
            if self.external_witness is not None:
                self.external_witness.setdefault("network", network)
                self.external_witness.setdefault("genesis", genesis)
                self.external_witness.setdefault("commitment", self.commitment)
            return None
        return None if self.chain_scope == scope else "CHAIN_MISMATCH"

    @classmethod
    def from_dict(cls, cfg: dict[str, Any], *, default_chain_scope: tuple[str, str] | None = None) -> "FencedJournal":
        if "chain_scope" in cfg:
            raw_cs = cfg["chain_scope"]
            scope = (str(raw_cs[0]), str(raw_cs[1])) if isinstance(raw_cs, (list, tuple)) and len(raw_cs) == 2 else None
        else:
            scope = (cfg["network"], cfg["genesis"]) if ("network" in cfg and "genesis" in cfg) else default_chain_scope
            if scope is None and (cfg.get("initial_entries") or "witness_commitment" in cfg or cfg.get("witness_pos", 0) != 0):
                scope = ("main", "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770")
        j = cls(
            cfg["journal_id"],
            external_witness=cfg.get("external_witness"),
            write_token=int(cfg.get("write_token", 1)),
            chain_scope=scope,
        )
        j.witness_readable = cfg.get("witness_readable", True)
        j.store_readable = cfg.get("store_readable", True)
        j.witness_journal_id = cfg.get("witness_journal_id", j.journal_id)
        j.write_token_active = cfg.get("write_token_active", True)
        for k, v in cfg.get("receipt_store", {}).items():
            j.receipt_store[k] = copy.deepcopy(v)
        for item in cfg.get("initial_entries", []):
            j.append(item["kind"], item["body"], check_external_witness=False)
        if "witness_pos" in cfg:
            j.witness_pos = cfg["witness_pos"]
        if "witness_commitment" in cfg:
            j.witness_commitment = cfg["witness_commitment"]
            j._explicit_witness_commitment = True
        for k, v in cfg.get("closures", {}).items():
            cv = copy.deepcopy(v)
            if isinstance(cv, dict) and "cause" not in cv:
                cv["cause"] = cv.get("reason", "SEAL_SPENT")
            j.closures[k] = cv
            if isinstance(cv, dict) and isinstance(cv.get("subject"), dict):
                ck = _closure_subject_key(cv["subject"], cv.get("cause"))
                j.closures[ck] = cv
        for k, v in cfg.get("nonces", {}).items():
            j.nonces[k] = v
        for k, v in cfg.get("receipts", {}).items():
            j.receipts[k] = copy.deepcopy(v)
            try:
                rsha = sl.content_addr(v)
                j.receipt_store[rsha] = copy.deepcopy(v)
                j.terminal_invocations[k] = {"outcome": v.get("payload", {}).get("outcome", "executed"), "receipt_sha256": rsha}
            except Exception:
                pass
        for k, v in cfg.get("terminal_invocations", {}).items():
            j.terminal_invocations[k] = copy.deepcopy(v)
        for k, v in cfg.get("unsettled_reservations", {}).items():
            if isinstance(v, dict) and "reservations" in v:
                j.unsettled_reservations[k] = copy.deepcopy(v)
            else:
                lines = copy.deepcopy(v) if isinstance(v, list) else [copy.deepcopy(v)]
                j.unsettled_reservations[k] = {"invocation_id": k, "reservations": lines}
        for item in cfg.get("quotas_used", []):
            j.quotas_used[(item["scope"], _normalize_qkey(item["quota_key"]), item["bucket_id"])] = int(item["used"])
        raw_qwm = cfg.get("quota_watermarks", {})
        if isinstance(raw_qwm, list):
            for wm_item in raw_qwm:
                j.quota_watermarks[_normalize_qkey(wm_item["qkey"])] = int(wm_item["watermark"])
        elif isinstance(raw_qwm, dict):
            for k, v in raw_qwm.items():
                j.quota_watermarks[_normalize_qkey(k)] = int(v)
        for item in cfg.get("manifest_heads", []):
            j.manifest_heads[(item["name"], item["reg_key"])] = copy.deepcopy(item)
        for k, v in cfg.get("sessions", {}).items():
            j.sessions[k] = copy.deepcopy(v)
            if isinstance(v, dict) and "session_id" in v:
                j.sessions_by_id[v["session_id"]] = j.sessions[k]
        for k, v in cfg.get("auth_nonces", {}).items():
            j.auth_nonces[k] = copy.deepcopy(v)
        for mid in cfg.get("migrations_applied", []):
            j.migrations_applied.add(mid)
        for lid, lhead in cfg.get("log_heads", {}).items():
            j.log_heads[lid] = copy.deepcopy(lhead)
        return j

    @classmethod
    def replay_persisted_entries(
        cls,
        journal_id: str,
        persisted_entries: list[dict[str, Any]],
        *,
        chain_scope: tuple[str, str] | None = None,
        receipt_store: dict[str, dict[str, Any]] | None = None,
        witness_pos: int | None = None,
        witness_commitment: str | None = None,
        witness_journal_id: str | None = None,
        write_token_active: bool = True,
        witness_readable: bool = True,
        store_readable: bool = True,
        require_witness: bool = True,
        external_witness: dict[str, Any] | None = None,
        write_token: int = 1,
        session_token_map: dict[str, str] | None = None,
    ) -> "FencedJournal":
        """Reconstruct a fresh FencedJournal strictly by replaying persisted wire-valid entries bound to (network, genesis) (D17-B11).

        Requires BOTH a verified `(network, genesis)` `chain_scope` (explicit or from `external_witness`)
        AND a verified external CAS witness head by default (`require_witness=True`); omitting either marks
        the witness unreadable so `check_continuity()` fails closed with `JOURNAL_LOST` and `bind_chain()`
        refuses `CHAIN_MISMATCH`.
        """
        eff_scope = chain_scope
        if (
            eff_scope is None
            and isinstance(external_witness, dict)
            and isinstance(external_witness.get("network"), str)
            and isinstance(external_witness.get("genesis"), str)
        ):
            eff_scope = (external_witness["network"], external_witness["genesis"])
        j = cls(journal_id, write_token=write_token, chain_scope=eff_scope)
        j.witness_readable = witness_readable
        j.store_readable = store_readable
        j.witness_journal_id = witness_journal_id if witness_journal_id is not None else journal_id
        j.write_token_active = write_token_active
        if eff_scope is None:
            j.witness_readable = False
            j.store_readable = False
            j._explicit_witness_commitment = True
            return j
        if receipt_store is not None:
            j.receipt_store = {k: copy.deepcopy(v) for k, v in receipt_store.items()}
        if not isinstance(persisted_entries, list):
            j.store_readable = False
            return j
        for e in persisted_entries:
            if (
                not isinstance(e, dict)
                or e.get("type") != "seallink-journal-entry/1"
                or e.get("journal_id") != journal_id
                or e.get("pos") != j.pos + 1
                or e.get("prev_commitment") != j.commitment
                or not isinstance(e.get("kind"), str)
                or not isinstance(e.get("body"), dict)
            ):
                j.store_readable = False
                break
            try:
                # Re-validate exact wire encoding & closed Draft 2020-12 schema of persisted entry (R1 #3, G7-11)
                j.append(e["kind"], e["body"], validate_entry=True, check_external_witness=False)
                if j.entries[-1] != e:
                    j.store_readable = False
                    break
            except Exception:
                j.store_readable = False
                break
        # Bind external CAS witness snapshot AFTER replay so check_continuity() verifies it!
        if external_witness is not None:
            j.external_witness = external_witness
            j.witness_journal_id = str(external_witness.get("journal_id", ""))
            j.witness_pos = int(external_witness.get("pos", -1))
            j.witness_commitment = str(external_witness.get("commitment", ""))
            j.write_token_active = (external_witness.get("active_write_token") == j.write_token) and write_token_active
        elif witness_pos is not None and witness_commitment is not None:
            j.witness_pos = int(witness_pos)
            j.witness_commitment = str(witness_commitment)
            j._explicit_witness_commitment = True
        elif require_witness:
            # G7-11: Missing external witness on restart MUST fail closed with JOURNAL_LOST!
            j.witness_readable = False
        if session_token_map:
            # D18-H09: NEVER overwrite a witness-anchored token_sha256 on restart; verify equality and fail closed on mismatch!
            for sid, thash in session_token_map.items():
                if sid in j.sessions_by_id:
                    existing_th = j.sessions_by_id[sid].get("token_sha256")
                    if existing_th is not None:
                        if existing_th != thash:
                            j.store_readable = False
                            break
                    else:
                        j.sessions_by_id[sid]["token_sha256"] = thash
                        j.sessions[thash] = j.sessions_by_id[sid]
        return j

    def check_continuity(self) -> str | None:
        """Check SPEC-06 §6 continuity precedence (with live external CAS witness & chain_scope sync, G7-11, D17-B11)."""
        if self.chain_scope is None:
            return "JOURNAL_LOST"
        if self.external_witness is not None:
            ew = self.external_witness
            self.witness_journal_id = str(ew.get("journal_id", ""))
            self.witness_pos = int(ew.get("pos", -1))
            self.witness_commitment = str(ew.get("commitment", ""))
            self.write_token_active = (ew.get("active_write_token") == self.write_token) and self.write_token_active
            if ("network" in ew and ew["network"] != self.chain_scope[0]) or (
                "genesis" in ew and ew["genesis"] != self.chain_scope[1]
            ):
                return "JOURNAL_LOST"
        if not self.witness_readable or not self.store_readable:
            return "JOURNAL_LOST"
        if self.witness_journal_id != self.journal_id:
            return "JOURNAL_LOST"
        if not self.write_token_active:
            return "JOURNAL_FENCED"
        if self.recovery_fenced_at is not None and not self.recovery_boundary_cleared:
            return "JOURNAL_FENCED"
        if self.pos == self.witness_pos and self.commitment == self.witness_commitment:
            return None
        if self.pos == self.witness_pos + 1 and self.entries and self.entries[-1]["prev_commitment"] == self.witness_commitment:
            self.witness_pos = self.pos
            self.witness_commitment = self.commitment
            if self.external_witness is not None:
                self.external_witness["pos"] = self.pos
                self.external_witness["commitment"] = self.commitment
            return None
        return "JOURNAL_LOST"

    def record_closure(
        self,
        subject: dict[str, Any],
        cause: str,
        *,
        observed_at: int,
        observed_height: int | None = None,
        spend_txid: str | None = None,
    ) -> dict[str, Any] | None:
        """Idempotently append a cause-keyed schema-valid ClosureSubject closure entry, preserving prior non-role closure causes (SPEC-05 §4.1, SPEC-06 §6, D18-M07)."""
        ckey = _closure_subject_key(subject, cause)
        existing = self.closures.get(ckey)
        if existing is not None:
            if subject.get("subject_kind") != "role":
                return None
            if existing.get("cause") == cause:
                ex_subj = existing.get("subject", {}) if isinstance(existing.get("subject"), dict) else {}
                if cause == "CRED_ISSUER_CLOSED":
                    new_hc = subject.get("cutoff_height")
                    old_hc = ex_subj.get("cutoff_height")
                    if new_hc is None or (old_hc is not None and int(old_hc) <= int(new_hc)):
                        return None
                elif cause == "NAME_ROLE_CHANGED":
                    new_rbh = subject.get("retired_before_height")
                    old_rbh = ex_subj.get("retired_before_height")
                    if old_rbh is None or (new_rbh is not None and int(new_rbh) <= int(old_rbh)):
                        return None
                else:
                    return None
        body: dict[str, Any] = {
            "cause": cause,
            "observed_at": int(observed_at),
            "subject": copy.deepcopy(subject),
        }
        if observed_height is not None:
            body["observed_height"] = int(observed_height)
        if spend_txid is not None:
            body["spend_txid"] = spend_txid
        return self.append("closure", body)

    def lookup_closure(
        self,
        subject: dict[str, Any],
        legacy_key: str | None = None,
        *,
        cause: str | None = None,
    ) -> dict[str, Any] | None:
        ckey = _closure_subject_key(subject, cause)
        if ckey in self.closures:
            return self.closures[ckey]
        if cause is not None:
            uncaused = _closure_subject_key(subject, None)
            hit = self.closures.get(uncaused)
            if isinstance(hit, dict) and hit.get("cause") == cause:
                return hit
        if legacy_key is not None and legacy_key in self.closures:
            return self.closures[legacy_key]
        return None

    def append(
        self,
        kind: str,
        body: dict[str, Any],
        *,
        validate_entry: bool = True,
        check_external_witness: bool = True,
    ) -> dict[str, Any]:
        if self.chain_scope is None:
            raise RuntimeError("JOURNAL_LOST")
        c_before = self.commitment
        entry = {
            "body": copy.deepcopy(body),
            "journal_id": self.journal_id,
            "kind": kind,
            "pos": self.pos + 1,
            "prev_commitment": c_before,
            "type": "seallink-journal-entry/1",
        }
        # R1 #3 / G7-11: Validate wire bytes, max_bytes (65536 B), and closed Draft 2020-12 schema BEFORE mutating state!
        max_b = registered_types()["seallink-journal-entry/1"]["max_bytes"]
        raw_entry = sl.jcs_encode(entry)
        if validate_entry:
            ok_w, res_w = sl.jcs_validate(raw_entry, max_bytes=max_b)
            if not ok_w:
                raise ValueError(str(res_w))
            if jsonschema_available():
                sch_err = validate_against_schema(
                    "schemas/invocation.schema.json#/$defs/JournalEntry", entry, require_jsonschema=False
                )
                if sch_err is not None:
                    raise ValueError(sch_err)
            # Note: JournalEntry Draft 2020-12 schema enforces outcome=="uncertain" => settlements[].released=="0".

        c_after = sl.journal_commit_step(c_before, entry)
        # D18-H09: Write-ahead local staging -> atomic external CAS advance -> local commit (discard staged entry on CAS failure!)
        self._staged_entry = {"entry": entry, "c_before": c_before, "c_after": c_after}
        try:
            if check_external_witness and self.external_witness is not None:
                ew = self.external_witness
                if ew.get("journal_id") != self.journal_id:
                    raise RuntimeError("JOURNAL_LOST")
                if ew.get("active_write_token") != self.write_token or not self.write_token_active:
                    self.write_token_active = False
                    raise PermissionError("JOURNAL_FENCED")
                ew_pos = int(ew.get("pos", -1))
                if ew_pos > self.pos:
                    raise PermissionError("JOURNAL_FENCED")
                if ew_pos != self.pos or ew.get("commitment") != c_before:
                    raise RuntimeError("JOURNAL_LOST")
                ew["pos"] = self.pos + 1
                ew["commitment"] = c_after
        except Exception:
            self._staged_entry = None
            raise

        self.pos += 1
        self.commitment = c_after
        self.witness_pos = self.pos
        self.witness_commitment = c_after
        self.entries.append(entry)
        self._staged_entry = None
        # Update materialized indices
        if kind == "closure":
            if "subject" in body and isinstance(body["subject"], dict):
                ckey = _closure_subject_key(body["subject"], body.get("cause"))
                if body["subject"].get("subject_kind") == "role" or ckey not in self.closures:
                    self.closures[ckey] = copy.deepcopy(body)
            elif "subject_id" in body:
                self.closures.setdefault(body["subject_id"], copy.deepcopy(body))
        elif kind == "nonce":
            if "grant_id" in body:
                self.nonces[(body["grant_id"], body["nonce"])] = body["invocation_id"]
            else:
                self.nonces[body["nonce"]] = body["invocation_id"]
        elif kind == "reservation":
            inv_id = body["invocation_id"]
            if "nonce" in body:
                self.nonces[(body["grant_id"], body["nonce"])] = inv_id
            lines = body["reservations"] if "reservations" in body else [body]
            res_rec: dict[str, Any] = {
                "grant_id": body["grant_id"],
                "invocation_id": inv_id,
                "recorded_at": body.get("recorded_at", 0),
                "reservations": copy.deepcopy(lines),
            }
            if "action" in body:
                res_rec["action"] = body["action"]
            if body.get("single_use") is True:
                res_rec["single_use"] = True
                res_rec["use_txid"] = body["use_txid"]
            self.unsettled_reservations[inv_id] = res_rec
            rec_at = body.get("recorded_at")
            for ln in lines:
                scope = (
                    f"row:{ln['grant_id']}:{ln['row_ordinal']}"
                    if ln["account"] == "row"
                    else f"{ln['account']}:{ln['grant_id']}"
                )
                qkey = (ln["quota_kind"], ln["resource"], ln["unit"], ln["window"])
                bkey = (scope, qkey, ln["bucket_id"])
                self.quotas_used[bkey] = self.quotas_used.get(bkey, 0) + int(ln["amount"])
                if ln["window"].startswith("seconds:") and rec_at is not None:
                    self.quota_watermarks[qkey] = max(self.quota_watermarks.get(qkey, 0), int(rec_at))
        elif kind == "settlement":
            inv_id = body["invocation_id"]
            rec_at = body.get("recorded_at")
            outcome = body.get("outcome", "executed")
            rsha = body.get("receipt_sha256")
            slines = body["settlements"] if "settlements" in body else ([body] if "quota_kind" in body else [])
            for ln in slines:
                if ln.get("window", "").startswith("seconds:") and rec_at is not None and "quota_kind" in ln:
                    sqkey = (ln["quota_kind"], ln["resource"], ln["unit"], ln["window"])
                    self.quota_watermarks[sqkey] = max(self.quota_watermarks.get(sqkey, 0), int(rec_at))
                released = int(ln.get("released", "0"))
                if released:
                    scope = (
                        f"row:{ln['grant_id']}:{ln['row_ordinal']}"
                        if ln["account"] == "row"
                        else f"{ln['account']}:{ln['grant_id']}"
                    )
                    qkey = (ln["quota_kind"], ln["resource"], ln["unit"], ln["window"])
                    bkey = (scope, qkey, ln["bucket_id"])
                    self.quotas_used[bkey] = max(0, self.quotas_used.get(bkey, 0) - released)
            if outcome != "uncertain":
                self.unsettled_reservations.pop(inv_id, None)
                self.terminal_invocations[inv_id] = {"outcome": outcome, "receipt_sha256": rsha}
            elif inv_id in self.unsettled_reservations and rsha:
                self.unsettled_reservations[inv_id]["uncertain_receipt_sha256"] = rsha
            # R3 Blocker #2 / L-11: Unified atomic single-use terminal closure inside settlement entry (+1 witness advance!)
            if body.get("single_use_consumed") is True and "closes_grant_id" in body:
                cgid = body["closes_grant_id"]
                self.closures[f"grant:{cgid}"] = {
                    "cause": "SINGLE_USE_CONSUMED",
                    "observed_at": int(rec_at or 0),
                    "spend_txid": body.get("use_txid", "0" * 64),
                    "subject": {"subject_id": cgid, "subject_kind": "grant"},
                }
                if inv_id in self.unsettled_reservations:
                    self.unsettled_reservations[inv_id]["single_use_consumed_recorded"] = True
            if outcome != "uncertain" and rsha and rsha in self.receipt_store:
                try:
                    if sl.content_addr(self.receipt_store[rsha]) == rsha:
                        self.receipts[inv_id] = copy.deepcopy(self.receipt_store[rsha])
                except Exception:
                    pass
        elif kind == "manifest-head":
            entry_mh: dict[str, Any] = {
                "anchoring_txid": body.get("anchoring_txid"),
                "anchoring_txid_active": True,
                "seq": int(body["seq"]),
                "sha256": body["manifest_sha256"],
            }
            if isinstance(body.get("sets"), dict):
                entry_mh["sets"] = copy.deepcopy(body["sets"])
            if isinstance(body.get("removed_sets"), dict):
                entry_mh["removed_sets"] = copy.deepcopy(body["removed_sets"])
            self.manifest_heads[(body["name"], _outpoint_key(body["registration"]))] = entry_mh
        elif kind == "session-state":
            sid = body["session_id"]
            op_s = body["op"]
            if "nonce" in body:
                self.nonces[(body["grant_id"], body["nonce"])] = sid
            prev = self.sessions_by_id.get(sid, {})
            updated = {
                **prev,
                "closed": (op_s == "close"),
                "exp": int(body["expires_at"]),
                "grant_id": body["grant_id"],
                "quotas": copy.deepcopy(body.get("quotas", prev.get("quotas", []))),
                "recorded_at": int(body["recorded_at"]),
                "session_id": sid,
                "slot_binding": body["slot_binding"],
            }
            if "token_sha256" in body:
                updated["token_sha256"] = body["token_sha256"]
            if "proof_path" in body:
                updated["proof_path"] = copy.deepcopy(body["proof_path"])
            if "root_recent_height" in body:
                updated["root_recent_height"] = int(body["root_recent_height"])
            self.sessions_by_id[sid] = updated
            if "token_sha256" in updated:
                self.sessions[updated["token_sha256"]] = updated
        elif kind == "session-use":
            sid = body["session_id"]
            rec_at = body.get("recorded_at")
            for ln in body.get("debits", []):
                scope = (
                    f"row:{ln['grant_id']}:{ln['row_ordinal']}"
                    if ln["account"] == "row"
                    else (f"session:{sid}" if ln["account"] == "session" else f"{ln['account']}:{ln['grant_id']}")
                )
                qkey = (ln["quota_kind"], ln["resource"], ln["unit"], ln["window"])
                bkey = (scope, qkey, ln["bucket_id"])
                self.quotas_used[bkey] = self.quotas_used.get(bkey, 0) + int(ln["amount"])
                if ln["window"].startswith("seconds:") and rec_at is not None:
                    self.quota_watermarks[qkey] = max(self.quota_watermarks.get(qkey, 0), int(rec_at))
        elif kind == "migration-applied":
            self.migrations_applied.add(body["migration_id"])
        elif kind == "log-head":
            self.log_heads[body["log_id"]] = copy.deepcopy(body)
        elif kind == "recovery":
            self.recovery_fenced_at = int(body["fenced_at"])
            self.recovery_boundary_cleared = False
        elif kind == "boundary":
            if self.recovery_fenced_at is not None and int(body["header_time"]) > self.recovery_fenced_at + 7200:
                self.recovery_boundary_cleared = True
        return {"entry": entry, "c_before": c_before, "c_after": c_after}


def _append_journal_checked(
    journal: FencedJournal, kind: str, body: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    """Append a validated JournalEntry to a CAS-fenced FencedJournal, mapping fencing/loss/wire errors cleanly."""
    try:
        return journal.append(kind, body), None
    except PermissionError:
        return None, "JOURNAL_FENCED"
    except RuntimeError:
        return None, "JOURNAL_LOST"
    except ValueError as exc:
        code_v = str(exc)
        return None, code_v if code_v in REGISTERED_REFUSAL_CODES else "WIRE_SIZE"


def _record_closure_checked(
    journal: FencedJournal,
    subject: dict[str, Any],
    cause: str,
    *,
    observed_at: int,
    observed_height: int | None = None,
    spend_txid: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Idempotently record a durable closure on a CAS-fenced FencedJournal, mapping fencing/loss/wire errors cleanly."""
    try:
        return (
            journal.record_closure(
                subject,
                cause,
                observed_at=observed_at,
                observed_height=observed_height,
                spend_txid=spend_txid,
            ),
            None,
        )
    except PermissionError:
        return None, "JOURNAL_FENCED"
    except RuntimeError:
        return None, "JOURNAL_LOST"
    except ValueError as exc:
        code_v = str(exc)
        return None, code_v if code_v in REGISTERED_REFUSAL_CODES else "WIRE_SIZE"


@dataclass(frozen=True)
class LedgerBindingProfile:
    """Registered Ledger Binding Profile parameters (SPEC-02 §1.2, SPEC-04 §6.1, D18-DEC-7B)."""
    network: str
    is_regtest: bool
    name_expiry_blocks: int
    voluntary_rebind_max_delay_blocks: int
    supports_namecoin_spv: bool
    recency_window_blocks: int = 432
    block_time_lag_slack_seconds: int = 7200

    def __post_init__(self) -> None:
        if (
            self.name_expiry_blocks <= 0
            or self.voluntary_rebind_max_delay_blocks <= 0
            or self.recency_window_blocks <= 0
            or self.block_time_lag_slack_seconds < 0
        ):
            raise ValueError("LedgerBindingProfile parameters must be valid non-negative/positive integers")
        if not self.is_regtest and self.voluntary_rebind_max_delay_blocks > self.name_expiry_blocks - 1000:
            raise ValueError("voluntary_rebind_max_delay_blocks MUST be <= name_expiry_blocks - 1000 on non-regtest")


DEFAULT_BINDING_PROFILES: dict[str, LedgerBindingProfile] = {
    "main": LedgerBindingProfile(
        network="main",
        is_regtest=False,
        name_expiry_blocks=36000,
        voluntary_rebind_max_delay_blocks=35000,
        supports_namecoin_spv=True,
        recency_window_blocks=432,
        block_time_lag_slack_seconds=7200,
    ),
    "regtest": LedgerBindingProfile(
        network="regtest",
        is_regtest=True,
        name_expiry_blocks=30,
        voluntary_rebind_max_delay_blocks=35000,
        supports_namecoin_spv=True,
        recency_window_blocks=432,
        block_time_lag_slack_seconds=7200,
    ),
}


class ChainView:
    """Declarative in-memory Namecoin/UTXO ledger view satisfying SPEC-02 §1."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.raw = copy.deepcopy(data)

    @property
    def network(self) -> str:
        return self.raw["network"]

    @property
    def genesis(self) -> str:
        return self.raw["genesis"]

    @property
    def tip_height(self) -> int:
        return int(self.raw["tip_height"])

    @property
    def tip_hash(self) -> str:
        return self.raw["tip_hash"]

    @property
    def now(self) -> int:
        return int(self.raw["now"])

    @property
    def name_expiry_blocks(self) -> int:
        prof = DEFAULT_BINDING_PROFILES.get(self.network)
        if prof is None:
            raise ValueError(f"unregistered network in ChainView: {self.network}")
        return prof.name_expiry_blocks

    @staticmethod
    def _merge_patch(target: dict[str, Any], patch: dict[str, Any]) -> None:
        """Recursive RFC 7396 JSON Merge Patch (RUNNERS.md §6, D18-M10)."""
        for k, v in patch.items():
            if v is None:
                target.pop(k, None)
            elif isinstance(v, dict) and isinstance(target.get(k), dict):
                ChainView._merge_patch(target[k], v)
            else:
                target[k] = copy.deepcopy(v)

    def apply_patch(self, patch: dict[str, Any]) -> None:
        """Apply a declarative RFC 7396 chain state transition (e.g., new block, mempool seal spend)."""
        ChainView._merge_patch(self.raw, patch)

    def get_name(self, name: str) -> dict[str, Any] | None:
        return self.raw.get("names", {}).get(name)

    def get_name_for_registration(
        self,
        name: str,
        expected_registration: dict[str, Any] | None,
        *,
        historical: bool = False,
    ) -> dict[str, Any] | None:
        """Select current active name record, or a pinned historical registration lineage for at_height lookups (B-5)."""
        cur = self.get_name(name)
        if not historical or expected_registration is None:
            return cur
        if cur is not None and cur.get("registration") == expected_registration:
            return cur
        for cand in self.raw.get("name_registrations", {}).get(name, []):
            if isinstance(cand, dict) and cand.get("registration") == expected_registration:
                return cand
        return None

    def get_tx(self, txid: str) -> dict[str, Any] | None:
        return self.raw.get("txs", {}).get(txid)

    def get_output(self, txid: str, vout: int) -> dict[str, Any] | None:
        tx = self.get_tx(txid)
        if not tx:
            return None
        return tx.get("outputs", {}).get(str(vout)) or tx.get("outputs", {}).get(vout)


ALL_OPTIONAL_MODULES: frozenset[str] = frozenset({
    "core",
    "bearer-sessions",
    "service-migration",
    "federated-screening",
    "artifact-notarization",
    "webauthn-fido2",
})


class Tier1Verifier:
    """Reference Verifier Core implementing SPEC-01 through SPEC-07."""

    _VALID_MODULES = ALL_OPTIONAL_MODULES
    _TYPE_REQUIRED_MODULE: dict[str, str] = {
        "seallink-session-open/1": "bearer-sessions",
        "seallink-migration/1": "service-migration",
        "seallink-ticket/1": "artifact-notarization",
        "seallink-tier2-name-history/1": "artifact-notarization",
    }

    def __init__(
        self,
        pinned_network: str = "main",
        pinned_genesis: str = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
        operator_min_depth: int = 1,
        allow_window_only: bool = False,
        trusted_origin_issuer_pins: list[dict[str, Any]] | None = None,
        enforce_schemas: bool = True,
        require_jsonschema: bool = True,
        max_history_steps: int = 4096,
        require_observation_bracket: bool = True,
        enabled_modules: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
        lag_limit: int = 1,
        future_bound_s: int = 600,
        recency_k: int = 432,
        max_automaton_steps: int = 1024,
        max_total_0x14_steps: int = 16384,
        allowed_fido2_origins: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
        expected_rp_id: str | None = None,
        extra_binding_profiles: dict[str, LedgerBindingProfile] | None = None,
    ) -> None:
        self.pinned_network = pinned_network
        self.pinned_genesis = pinned_genesis
        self.binding_profiles: dict[str, LedgerBindingProfile] = dict(DEFAULT_BINDING_PROFILES)
        if extra_binding_profiles:
            self.binding_profiles.update(extra_binding_profiles)
        self.binding_profile: LedgerBindingProfile | None = self.binding_profiles.get(pinned_network)
        self.operator_min_depth = operator_min_depth
        self.allow_window_only = allow_window_only
        self.enforce_schemas = enforce_schemas
        self.require_jsonschema = require_jsonschema
        # B-1 (SL-ORIG-002): Trust origin issuers strictly by complete schema-valid NamePin — NEVER bare strings or typos!
        self.trusted_origin_issuer_pins: list[dict[str, Any]] = []
        if trusted_origin_issuer_pins is not None:
            if not isinstance(trusted_origin_issuer_pins, (list, tuple)):
                raise ValueError("trusted_origin_issuer_pins must be a list of NamePin dicts")
            for p in trusted_origin_issuer_pins:
                if not isinstance(p, dict) or not all(k in p for k in ("name", "registration", "owner_policy")):
                    raise ValueError("trusted_origin_issuer_pins entries MUST be full NamePin dicts (bare strings forbidden)")
                if self.enforce_schemas:
                    pin_err = validate_against_schema(
                        "schemas/common.schema.json#/$defs/NamePin",
                        p,
                        require_jsonschema=self.require_jsonschema,
                    )
                    if pin_err is not None:
                        raise ValueError(f"invalid NamePin in trusted_origin_issuer_pins: {pin_err}")
                sl.compile_script_policy(p["owner_policy"])
                self.trusted_origin_issuer_pins.append(copy.deepcopy(p))
        self.max_history_steps = max_history_steps
        self.max_automaton_steps = int(max_automaton_steps)
        self.max_total_0x14_steps = int(max_total_0x14_steps)
        self.allowed_fido2_origins: frozenset[str] = frozenset(allowed_fido2_origins) if allowed_fido2_origins else frozenset()
        self.expected_rp_id: str | None = expected_rp_id
        self.require_observation_bracket = require_observation_bracket
        self.lag_limit = int(lag_limit)
        self.future_bound_s = int(future_bound_s)
        self.recency_k = int(recency_k)
        # M-12 / R12-L6: Fail-closed default (core-only when enabled_modules is omitted); strictly validate explicit collections
        if enabled_modules is None:
            self.enabled_modules: frozenset[str] = frozenset({"core"})
        else:
            if isinstance(enabled_modules, (str, bytes)) or not isinstance(enabled_modules, (set, frozenset, list, tuple)):
                raise ValueError("enabled_modules must be a collection of registered module names")
            mods = frozenset(enabled_modules)
            unknown = mods - self._VALID_MODULES
            if unknown or "core" not in mods:
                raise ValueError(f"invalid enabled_modules: {sorted(mods)}")
            self.enabled_modules = mods

    def _name_expiry_blocks(self, chain: ChainView) -> int:
        if self.binding_profile is None:
            raise ValueError("unregistered LedgerBindingProfile")
        return self.binding_profile.name_expiry_blocks

    def _check_chain_binding(self, chain: ChainView) -> str | None:
        """Fail closed CHAIN_MISMATCH on unregistered LedgerBindingProfile or foreign-chain ChainView (SPEC-02 §1.2, D17-B14, L4-11)."""
        if self.binding_profile is None or chain.network != self.pinned_network or chain.genesis != self.pinned_genesis:
            return "CHAIN_MISMATCH"
        return None

    @staticmethod
    def _tx_confirmed_height(tx: dict[str, Any] | None, chain: ChainView) -> int | None:
        """Return active-chain confirmed_height of `tx` iff block_hash maps to confirmed_height in chain.blocks (SPEC-02 §2.2, D17-B14)."""
        if not isinstance(tx, dict):
            return None
        h = tx.get("confirmed_height")
        if h is None or isinstance(h, bool) or not isinstance(h, int) or h < 0 or h > chain.tip_height:
            return None
        bh = tx.get("block_hash")
        blocks = chain.raw.get("blocks")
        if not isinstance(bh, str) or len(bh) != 64 or not isinstance(blocks, dict) or blocks.get(bh) != h:
            return None
        return h

    def _check_journal(self, journal: FencedJournal | None) -> str | None:
        if journal is None:
            return None
        c_err = journal.bind_chain(self.pinned_network, self.pinned_genesis)
        if c_err:
            return c_err
        return journal.check_continuity()

    # ------------------------------------------------------------------
    # SPEC-01 §7 Wire Pipeline (steps 1..9b, closed Draft 2020-12 schemas)
    # ------------------------------------------------------------------

    def verify_wire_bytes(
        self,
        raw: bytes,
        schema_validator_fn: Any = None,
        max_bytes_override: int | None = None,
        allow_untyped: bool = False,
    ) -> tuple[bool, Any]:
        """Execute SPEC-01 §7 steps 1..9b on raw bytes. Returns (True, obj) or (False, refusal_code)."""
        max_b = max_bytes_override if max_bytes_override is not None else 1048576
        ok, res = sl.jcs_validate(raw, max_bytes=max_b)
        if not ok:
            return False, res
        obj = res
        reg = registered_types()
        # Step 6/7: Extract & validate registered type (missing type refuses WIRE_TYPE unless allow_untyped)
        if "payload" in obj:
            if not isinstance(obj["payload"], dict):
                return False, "WIRE_MEMBER"
            obj_type = obj["payload"].get("type") if "type" in obj["payload"] else obj.get("type")
        else:
            obj_type = obj.get("type")
        if obj_type is None:
            if not allow_untyped:
                return False, "WIRE_TYPE"
        else:
            if not isinstance(obj_type, str) or obj_type not in reg:
                return False, "WIRE_TYPE"
            # Step 7 per-type max_bytes runs BEFORE optional-module gate (SPEC-01 §7)
            type_max = reg[obj_type]["max_bytes"]
            if len(raw) > type_max:
                return False, "WIRE_SIZE"
            # Step 7b: Uniform disabled optional module rejection across ALL wire & domain entrypoints
            req_mod = self._TYPE_REQUIRED_MODULE.get(obj_type)
            if req_mod is None and "payload" in obj and isinstance(obj["payload"], dict):
                p_mod = obj["payload"]
                if obj_type == "seallink-owner-command/1" and p_mod.get("command") == "approve-pii-disclosure":
                    req_mod = "federated-screening"
                elif obj_type == "seallink-statement/1" and p_mod.get("statement_kind") in ("migration-accept", "migration-fence"):
                    req_mod = "service-migration"
                elif obj_type == "seallink-assent/1" and p_mod.get("target_type") == "seallink-migration/1":
                    req_mod = "service-migration"
            if req_mod is not None and req_mod not in self.enabled_modules:
                return False, "ACTION_UNSUPPORTED"
        # Step 8: Closed Draft 2020-12 JSON Schema validation (ANY schema failure -> WIRE_MEMBER) + structural membership invariants
        if obj_type in reg:
            if schema_validator_fn is not None:
                err = schema_validator_fn(reg[obj_type]["schema"], obj)
                if err is not None:
                    return False, err
            elif self.enforce_schemas:
                err = validate_against_schema(reg[obj_type]["schema"], obj, require_jsonschema=self.require_jsonschema)
                if err is not None:
                    return False, err
                if obj_type == "seallink-invocation/1":
                    act = obj["payload"].get("action")
                    act_prof = ACTION_PROFILES.get(act)
                    if act_prof is not None and "args_schema" in act_prof:
                        aerr = validate_against_schema(
                            act_prof["args_schema"], obj["payload"].get("arguments"), require_jsonschema=self.require_jsonschema
                        )
                        if aerr is not None:
                            return False, aerr
        code_s8 = self._check_wire_semantics_step8_member(obj)
        if code_s8:
            return False, code_s8
        # Step 9a: Optional webauthn-fido2 module gate BEFORE semantic/crypto passes (SPEC-01 §7 -> ACTION_UNSUPPORTED)
        root_type_w = sl._extract_root_type(obj)
        if "webauthn-fido2" not in self.enabled_modules and _uses_webauthn_fido2(obj, None, root_type_w):
            return False, "ACTION_UNSUPPORTED"
        # Step 9b.1 (WIRE_INTEGER) -> Step 9b.2 (WIRE_STRING LocatorUri against SSOT locator-schemes.json)
        code_pre = self._check_wire_semantics_pre_key(obj)
        if code_pre:
            return False, code_pre
        # Step 9b.3 (WIRE_KEY) -> Step 9b.4 (WIRE_SIGNATURE embedded policies, rp_id match, & crypto sigs)
        bad_key, bad_sig, bad_script = _collect_curve_key_errors(obj, None, root_type_w)
        if bad_key:
            return False, "WIRE_KEY"
        if bad_sig:
            return False, "WIRE_SIGNATURE"
        if "signatures" in obj or "guardian_approvals" in obj:
            if (
                obj_type in ("seallink-auth-challenge/1", "seallink-auth-upgrade/1")
                and "signatures" in obj
                and obj["payload"].get("auth_alg") in sl.FIDO2_ALGS
                and obj["payload"].get("rp_id") != obj["signatures"].get("policy", {}).get("rp_id")
            ):
                return False, "WIRE_SIGNATURE"
            ok_sig, sig_code = sl.verify_envelope_signatures(obj, allowed_origins=self.allowed_fido2_origins)
            if not ok_sig:
                return False, sig_code
        # Step 9b.5 (WIRE_CONSTRAINT) -> Step 9b.6 (CHAIN_SCRIPT_UNSUPPORTED) -> ORIGIN_UNVERIFIED / GUARDIAN_POLICY_INVALID
        code_post = self._check_wire_semantics_post_key(obj, bad_script)
        if code_post:
            return False, code_post
        return True, obj

    def _verify_object_wire(self, obj: Any, expected_type: str | None = None) -> tuple[bool, Any]:
        """Validate raw wire bytes directly, or encode a Python dict to canonical JCS, via verify_wire_bytes."""
        if isinstance(obj, (bytes, bytearray)):
            raw = bytes(obj)
        elif isinstance(obj, dict):
            try:
                raw = sl.jcs_encode(obj)
            except ValueError as exc:
                return False, str(exc)
        else:
            return False, "WIRE_JSON"
        ok, res = self.verify_wire_bytes(raw)
        if not ok:
            return False, res
        if expected_type is not None:
            got_type = res["payload"].get("type") if "payload" in res else res.get("type")
            if got_type != expected_type:
                return False, "WIRE_TYPE"
        return True, res

    def _check_wire_semantics_step8_member(self, obj: dict[str, Any]) -> str | None:
        """Step 8 cross-field structural membership checks mapping to WIRE_MEMBER (SPEC-01 §7)."""
        payload = obj["payload"] if ("payload" in obj and isinstance(obj["payload"], dict)) else obj
        t = payload.get("type")
        if t == "seallink-receipt/1":
            rc = payload.get("refusal_code")
            if rc is not None and rc not in REGISTERED_REFUSAL_CODES:
                return "WIRE_MEMBER"
        elif t == "seallink-contract/1":
            parties = payload.get("parties")
            if isinstance(parties, list):
                pids = [pt.get("party_id") for pt in parties if isinstance(pt, dict) and "party_id" in pt]
                if len(pids) != len(set(pids)):
                    return "WIRE_MEMBER"
        elif t == "seallink-notary/1" and payload.get("act_kind") == "contract-ruling":
            det = payload.get("details")
            if isinstance(det, dict) and det.get("contract_id") != payload.get("target_sha256"):
                return "WIRE_MEMBER"
        elif t == "seallink-manifest/1":
            provs = payload.get("providers")
            if isinstance(provs, list):
                pkeys = [
                    (p.get("service_type"), p.get("label"))
                    for p in provs
                    if isinstance(p, dict) and "service_type" in p and "label" in p
                ]
                if len(pkeys) != len(set(pkeys)):
                    return "WIRE_MEMBER"
        return None

    def _check_wire_semantics_pre_key(self, obj: dict[str, Any]) -> str | None:
        """Step 9b.1 (WIRE_INTEGER) -> Step 9b.2 (WIRE_STRING LocatorUri) before WIRE_KEY (SPEC-01 §7)."""
        payload = obj["payload"] if ("payload" in obj and isinstance(obj["payload"], dict)) else obj
        t = payload.get("type")
        # 1. WIRE_INTEGER pass
        if t == "seallink-grant/1":
            nb = payload.get("not_before_height")
            na = payload.get("not_after_height")
            rev = payload.get("revocation", {})
            if isinstance(nb, int) and isinstance(na, int):
                if nb >= na or (isinstance(rev, dict) and rev.get("mode") == "window_only" and (na - nb) > 12):
                    return "WIRE_INTEGER"
        elif t == "seallink-receipt/1":
            for sln in payload.get("settlements", []):
                if isinstance(sln, dict) and all(k in sln for k in ("reserved", "settled", "released")):
                    if int(sln["reserved"]) != int(sln["settled"]) + int(sln["released"]):
                        return "WIRE_INTEGER"
        elif t == "seallink-contract/1":
            w = payload.get("window")
            if isinstance(w, dict) and "not_after_height" in w and w["not_after_height"] <= w["not_before_height"]:
                return "WIRE_INTEGER"
            mci = payload.get("machine_clause_indices", [])
            cc = payload.get("clause_commitments", [])
            if isinstance(mci, list) and isinstance(cc, list):
                if any(mci[i] >= mci[i + 1] for i in range(len(mci) - 1)) or any(not isinstance(i, int) or i < 0 or i >= len(cc) for i in mci):
                    return "WIRE_INTEGER"
        elif t == "seallink-notary/1" and payload.get("act_kind") == "contract-ruling":
            det_cr = payload.get("details", {})
            dci = det_cr.get("disclosed_clause_indices") if isinstance(det_cr, dict) else None
            if isinstance(dci, list) and any(dci[i] >= dci[i + 1] for i in range(len(dci) - 1)):
                return "WIRE_INTEGER"
        elif t == "seallink-credential/1":
            if "not_after_height" in payload and payload["not_after_height"] <= payload["not_before_height"]:
                return "WIRE_INTEGER"
        elif t == "seallink-origin/1" and isinstance(payload.get("guardian_policy"), dict):
            ok_gi, code_gi = sl.check_guardian_policy_integers(payload["guardian_policy"])
            if not ok_gi:
                return code_gi
        elif t == "seallink-guardian-roster/1":
            ok_gi, code_gi = sl.check_guardian_policy_integers(payload)
            if not ok_gi:
                return code_gi

        # 2. WIRE_STRING pass (LocatorUri, HttpsUri, and RelayUri against SSOT registry/locator-schemes.json, D18-H07)
        if t == "seallink-card/1":
            locs: list[str] = []
            av = payload.get("avatar")
            if isinstance(av, dict) and isinstance(av.get("locators"), list):
                locs.extend(x for x in av["locators"] if isinstance(x, str))
            avs = payload.get("avatars")
            if isinstance(avs, dict):
                for a_item in avs.values():
                    if isinstance(a_item, dict) and isinstance(a_item.get("locators"), list):
                        locs.extend(x for x in a_item["locators"] if isinstance(x, str))
            links = payload.get("links")
            if isinstance(links, list):
                for lnk in links:
                    if isinstance(lnk, dict) and isinstance(lnk.get("url"), str):
                        locs.append(lnk["url"])
            if any(not _validate_locator_uri_step9b(u) for u in locs):
                return "WIRE_STRING"
            relays = payload.get("relays")
            if isinstance(relays, list) and any(not isinstance(r, str) or not sl.validate_relay_uri(r) for r in relays):
                return "WIRE_STRING"
        elif t == "seallink-manifest/1":
            svc = payload.get("service")
            if isinstance(svc, dict) and isinstance(svc.get("endpoint"), str):
                if not sl.validate_https_uri(svc["endpoint"]):
                    return "WIRE_STRING"
            for rblk in ("cred", "notary", "release"):
                rb_obj = payload.get(rblk)
                if isinstance(rb_obj, dict) and isinstance(rb_obj.get("mirror_endpoints"), list):
                    if any(
                        not isinstance(m, dict) or not isinstance(m.get("url"), str) or not sl.validate_https_uri(m["url"])
                        for m in rb_obj["mirror_endpoints"]
                    ):
                        return "WIRE_STRING"
        elif t == "seallink-statement/1" and payload.get("statement_kind") == "profile-section":
            plocs = payload.get("locators")
            if isinstance(plocs, list) and any(not isinstance(u, str) or not _validate_locator_uri_step9b(u) for u in plocs):
                return "WIRE_STRING"
        return None

    def _check_wire_semantics_post_key(self, obj: dict[str, Any], bad_script: bool) -> str | None:
        """Step 9b.5 (WIRE_CONSTRAINT) -> Step 9b.6 (CHAIN_SCRIPT_UNSUPPORTED) -> ORIGIN_UNVERIFIED / GUARDIAN_POLICY_INVALID."""
        payload = obj["payload"] if ("payload" in obj and isinstance(obj["payload"], dict)) else obj
        t = payload.get("type")
        if t == "seallink-grant/1":
            all_caps: list[dict[str, Any]] = [c for c in payload.get("capabilities", []) if isinstance(c, dict)]
            if "delegate" in payload and isinstance(payload["delegate"], dict):
                pools_g = payload["delegate"].get("pools", [])
                if isinstance(pools_g, list):
                    p_keys = [
                        (q["kind"], q["resource"], q["unit"], q["window"])
                        for q in pools_g
                        if isinstance(q, dict) and all(f in q for f in ("kind", "resource", "unit", "window"))
                    ]
                    if len(p_keys) != len(set(p_keys)):
                        return "WIRE_CONSTRAINT"
                for g in payload["delegate"].get("groups", []):
                    if isinstance(g, dict):
                        all_caps.extend(c for c in g.get("template", {}).get("capabilities", []) if isinstance(c, dict))
            for cap in all_caps:
                where = cap.get("where", {})
                act_prof = ACTION_PROFILES.get(cap.get("action", ""))
                allowed_where = act_prof.get("allowed_where_predicates") if act_prof else None
                if isinstance(where, dict):
                    for arg_k, pred in where.items():
                        if not isinstance(pred, dict) or not sl.validate_predicate(pred):
                            return "WIRE_CONSTRAINT"
                        if allowed_where is not None:
                            op_k = next(iter(pred.keys()))
                            if arg_k not in allowed_where or op_k not in allowed_where[arg_k]:
                                return "WIRE_CONSTRAINT"
                quotas = cap.get("quotas", [])
                if isinstance(quotas, list):
                    q_keys = [(q["kind"], q["resource"], q["unit"], q["window"]) for q in quotas if isinstance(q, dict) and all(f in q for f in ("kind", "resource", "unit", "window"))]
                    if len(q_keys) != len(set(q_keys)):
                        return "WIRE_CONSTRAINT"
        elif t == "seallink-session-open/1":
            quotas = payload.get("quotas", [])
            if isinstance(quotas, list):
                q_keys = [(q["kind"], q["resource"], q["unit"], q["window"]) for q in quotas if isinstance(q, dict) and all(f in q for f in ("kind", "resource", "unit", "window"))]
                if len(q_keys) != len(set(q_keys)):
                    return "WIRE_CONSTRAINT"
        if bad_script:
            return "CHAIN_SCRIPT_UNSUPPORTED"
        if t == "seallink-tier2-name-history/1":
            for fld in ("cursor_owner_policy", "final_owner_policy"):
                pol_t2 = payload.get(fld)
                if isinstance(pol_t2, dict) and pol_t2.get("kind") == "branch":
                    return "CHAIN_SCRIPT_UNSUPPORTED"
            nc_t2 = payload.get("next_cursor")
            if isinstance(nc_t2, dict) and isinstance(nc_t2.get("owner_policy"), dict) and nc_t2["owner_policy"].get("kind") == "branch":
                return "CHAIN_SCRIPT_UNSUPPORTED"
        if t == "seallink-origin/1":
            nr = payload.get("name_recovery")
            gp_o = payload.get("guardian_policy")
            seal_list: list[Any] = [payload.get("binding_seal"), payload.get("status_seal")]
            if isinstance(nr, dict) and nr.get("mode") == "dual_party_delayed":
                seal_list.append(nr.get("recovery_seal"))
            if isinstance(gp_o, dict):
                seal_list.append(gp_o.get("roster_seal"))
                seal_list.extend(s.get("vacant_utxo") for s in gp_o.get("slots", []) if isinstance(s, dict))
            op_keys = [(s["txid"], s["vout"]) for s in seal_list if isinstance(s, dict) and "txid" in s and "vout" in s]
            dup_seals = len(op_keys) != len(set(op_keys))
            bad_rec_keys = (
                isinstance(nr, dict)
                and nr.get("mode") == "dual_party_delayed"
                and (
                    nr.get("disposer_pk") == nr.get("arbiter_pk")
                    or not sl.branch_key_spec_xcoords(nr.get("disposer_pk")).isdisjoint(sl.branch_key_spec_xcoords(nr.get("arbiter_pk")))
                )
            )
            if dup_seals or bad_rec_keys:
                return "ORIGIN_UNVERIFIED"
            if isinstance(nr, dict) and nr.get("mode") == "dual_party_delayed" and isinstance(nr.get("recovery_seal"), dict):
                try:
                    exp_rec_spk, _ = sl.compile_script_policy({"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(nr["disposer_pk"], nr["arbiter_pk"])})
                    got_rec_spk, _ = sl.compile_script_policy(nr["recovery_seal"]["script_policy"])
                    rec_ok = (got_rec_spk == exp_rec_spk)
                except (ValueError, KeyError, TypeError):
                    rec_ok = False
                if not rec_ok:
                    return "CHAIN_SCRIPT_UNSUPPORTED"
            if isinstance(gp_o, dict):
                ok_g, code_g = sl.check_guardian_policy_consistency(gp_o)
                if not ok_g:
                    return code_g
        elif t == "seallink-guardian-roster/1":
            ok_g, code_g = sl.check_guardian_policy_consistency(payload)
            if not ok_g:
                return code_g
        return None

    @staticmethod
    def _extract_slnk_bytes_strict(rec: dict[str, Any]) -> tuple[bytes | None, bool]:
        """Return `(slnk_bytes_or_None, frame_invalid)` enforcing <= 1 zero-value SLNK output across opreturns[], indexed outputs{}, or opreturn_hex (SPEC-02 §5.2, D18-DEC-4)."""
        if "opreturns" in rec and isinstance(rec["opreturns"], list):
            raw_oprets = [it for it in rec["opreturns"] if isinstance(it, dict)]
        else:
            raw_oprets = []
            outs_d = rec.get("outputs")
            if isinstance(outs_d, dict):
                for _vk, _ov in outs_d.items():
                    if isinstance(_ov, dict) and isinstance(_ov.get("script_pubkey_hex"), str):
                        if _ov["script_pubkey_hex"].lower().startswith("6a"):
                            raw_oprets.append({
                                "script_pubkey_hex": _ov["script_pubkey_hex"],
                                "value_sat": _ov.get("value_sat", 0),
                            })
            if not raw_oprets and rec.get("opreturn_hex"):
                raw_oprets = [{"script_pubkey_hex": rec["opreturn_hex"], "value_sat": rec.get("opreturn_value_sat", 0)}]
            if not raw_oprets:
                return None, False
        slnk_items: list[tuple[dict[str, Any], bytes]] = []
        for it in raw_oprets:
            try:
                sb = bytes.fromhex(it.get("script_pubkey_hex", ""))
            except ValueError:
                return None, True
            if sl.is_slnk_opreturn(sb):
                slnk_items.append((it, sb))
        if len(slnk_items) > 1 or (len(slnk_items) == 1 and slnk_items[0][0].get("value_sat", 0) != 0):
            return None, True
        return (slnk_items[0][1], False) if slnk_items else (None, False)

    @staticmethod
    def _decode_opreturn_tx(
        tx: dict[str, Any] | None,
        *,
        chain: ChainView | None = None,
        require_confirmed: bool = True,
        expected_action: str | None = None,
        expected_commitment: str | None = None,
    ) -> dict[str, Any] | None:
        """Decode and validate a single zero-value SLNK OP_RETURN frame on `tx` (SPEC-02 §5.2, H-23, D17-B14)."""
        if not tx:
            return None
        if require_confirmed:
            if chain is not None:
                if Tier1Verifier._tx_confirmed_height(tx, chain) is None:
                    return None
            elif tx.get("confirmed_height") is None:
                return None
        slnk_b, bad = Tier1Verifier._extract_slnk_bytes_strict(tx)
        if bad or slnk_b is None:
            return None
        try:
            dec = sl.decode_opreturn(slnk_b)
        except ValueError:
            return None
        if expected_action is not None and dec["action"] != expected_action:
            return None
        if expected_commitment is not None and dec["commitment"] != expected_commitment:
            return None
        return dec

    # ------------------------------------------------------------------
    # SPEC-02 §4 Chain Observation & Freshness
    # ------------------------------------------------------------------

    def _is_bracket_consistent(self, chain: ChainView) -> bool:
        c = chain.raw
        ob = c.get("observation_bracket")
        ob_complete = False
        if isinstance(ob, dict):
            if ob.get("consistent") is not True:
                return False
            st = ob.get("start")
            en = ob.get("end")
            if (
                not isinstance(st, dict)
                or not isinstance(en, dict)
                or st.get("height") != en.get("height")
                or st.get("hash") != en.get("hash")
                or st.get("height") != chain.tip_height
                or st.get("hash") != chain.tip_hash
            ):
                return False
            ob_complete = True
        elif ob is not None:
            return False
        rb = c.get("rebracket_tip")
        if rb and (rb.get("height") != chain.tip_height or rb.get("hash") != chain.tip_hash):
            return False
        return ob_complete or not self.require_observation_bracket

    def check_chain_observation(self, chain: ChainView, risk_class: int = 1) -> str | None:
        c = chain.raw
        # Step 4a: Snapshot bracket consistency FIRST (before peer comparison! SPEC-02 §4, H-1 / SL-LDGR-015)
        if (self.require_observation_bracket or c.get("observation_bracket") is not None) and not self._is_bracket_consistent(chain):
            return "CHAIN_OBSERVATION_VOID"
        blocks_chk = c.get("blocks")
        if isinstance(blocks_chk, dict) and chain.tip_hash in blocks_chk and blocks_chk[chain.tip_hash] != chain.tip_height:
            return "CHAIN_OBSERVATION_VOID"
        # Step 4b: Registered LedgerBindingProfile + chain/genesis pin (fail closed on unregistered <slug>:<net>!)
        cb_obs = self._check_chain_binding(chain)
        if cb_obs:
            return cb_obs
        # Step 4c: Reading node health (!IBD, txindex=true, node_reachable=true, header lag <= self.lag_limit; omitted -> fail closed!)
        in_ibd = c.get("in_ibd")
        txindex = c.get("txindex")
        node_reachable = c.get("node_reachable")
        best_hdr = c.get("best_header_height")
        if (
            not isinstance(in_ibd, bool)
            or not isinstance(txindex, bool)
            or not isinstance(node_reachable, bool)
            or not isinstance(best_hdr, int)
            or isinstance(best_hdr, bool)
            or in_ibd
            or not txindex
            or not node_reachable
        ):
            return "CHAIN_UNHEALTHY"
        if best_hdr - chain.tip_height > self.lag_limit:
            return "CHAIN_UNHEALTHY"
        # Step 4d: Require >= 1 healthy independent comparison peer with mandatory (height, hash_at_tip); single disagreeing peer vetoes (H-1)
        peers_raw = c.get("comparison_peers")
        healthy_peers = (
            [p for p in peers_raw if isinstance(p, dict) and p.get("healthy") is True]
            if isinstance(peers_raw, list)
            else []
        )
        if not healthy_peers:
            return "CHAIN_UNHEALTHY"
        for peer in healthy_peers:
            p_h = peer.get("height")
            p_hash = peer.get("hash_at_tip")
            if not isinstance(p_h, int) or isinstance(p_h, bool) or not isinstance(p_hash, str) or len(p_hash) != 64:
                return "CHAIN_UNHEALTHY"
            if p_h > chain.tip_height or p_hash != chain.tip_hash:
                return "CHAIN_NODE_DISAGREEMENT"
        # Step 4e: Monotonic UTC clock watermark & future header bound S (verifier config; non-regtest forbids regtest_deterministic!)
        now = c.get("now")
        watermark = c.get("clock_watermark")
        hdr_time = c.get("tip_header_time")
        first_sight = c.get("tip_first_sight")
        if (
            not isinstance(now, int)
            or isinstance(now, bool)
            or not isinstance(watermark, int)
            or isinstance(watermark, bool)
            or not isinstance(hdr_time, int)
            or isinstance(hdr_time, bool)
            or not isinstance(first_sight, int)
            or isinstance(first_sight, bool)
        ):
            return "CHAIN_CLOCK_ERROR"
        if now < watermark or (not self.binding_profile.is_regtest and c.get("clock_source") == "regtest_deterministic"):
            return "CHAIN_CLOCK_ERROR"
        if hdr_time - now > self.future_bound_s:
            return "CHAIN_CLOCK_ERROR"
        # Step 4f: Dual tip-age freshness (evaluated at unified decision clock & closing bracket)
        tip_age = max(now - hdr_time, now - first_sight)
        cutoff = 3600 if risk_class == 1 else 5400
        if tip_age > cutoff:
            return "CHAIN_TIP_STALE"
        if self.require_observation_bracket or c.get("observation_bracket") is not None:
            rb_err = self.check_rebracket(chain, risk_class=risk_class)
            if rb_err:
                return rb_err
        return None

    @staticmethod
    def _decision_now(chain: ChainView) -> int:
        """Unified closing-bracket decision clock (SPEC-02 §4 item 5, SPEC-06 §4/§5, L3-18, L5-L02)."""
        rb_tip = chain.raw.get("rebracket_tip")
        if isinstance(rb_tip, dict) and isinstance(rb_tip.get("now"), int) and not isinstance(rb_tip.get("now"), bool):
            return int(rb_tip["now"])
        return chain.now

    def check_rebracket(self, chain: ChainView, risk_class: int = 1) -> str | None:
        rb = chain.raw.get("rebracket_tip")
        if rb is not None and not isinstance(rb, dict):
            return "CHAIN_CLOCK_ERROR"
        if not self._is_bracket_consistent(chain):
            return "CHAIN_OBSERVATION_VOID"
        if not rb:
            return None
        now = rb.get("now", chain.now)
        watermark = rb.get("clock_watermark", chain.raw.get("clock_watermark", 0))
        hdr_time = rb.get("header_time", chain.raw.get("tip_header_time", now - 60 if isinstance(now, int) and not isinstance(now, bool) else 0))
        first_sight = rb.get("first_sight", chain.raw.get("tip_first_sight", hdr_time))
        if (
            not isinstance(now, int)
            or isinstance(now, bool)
            or not isinstance(watermark, int)
            or isinstance(watermark, bool)
            or not isinstance(hdr_time, int)
            or isinstance(hdr_time, bool)
            or not isinstance(first_sight, int)
            or isinstance(first_sight, bool)
            or now < watermark
            or now < chain.now
            or (hdr_time - now) > self.future_bound_s
        ):
            return "CHAIN_CLOCK_ERROR"
        tip_age = max(now - hdr_time, now - first_sight)
        cutoff = 3600 if risk_class == 1 else 5400
        if tip_age > cutoff:
            return "CHAIN_TIP_STALE"
        return None

    # ------------------------------------------------------------------
    # SPEC-02 §5 & §6 Derived Witness W, Seals & Single-Use Attribution
    # ------------------------------------------------------------------

    @staticmethod
    def _is_der_sighash_all(item: Any) -> bool:
        """Strictly parse BIP-66 ASN.1 DER ECDSA signature + trailing 0x01 SIGHASH_ALL."""
        if not isinstance(item, str) or len(item) % 2 != 0:
            return False
        try:
            raw = bytes.fromhex(item)
        except ValueError:
            return False
        parsed = sl.parse_bip66_der_sig(raw)
        return parsed is not None and parsed[2] == 0x01

    def _tx_satisfies_witness_w(self, tx: dict[str, Any] | None, chain: ChainView | None = None) -> bool:
        """Unified Witness Profile W check: native SegWit v0 prevout binding (HASH160/SHA256) + strict BIP-66 DER + 0x01 SIGHASH_ALL on all inputs (SPEC-02 §5.1, L4-08)."""
        assert isinstance(tx, dict)
        inputs = tx.get("inputs")
        if not isinstance(inputs, list) or not inputs:
            return False
        for inp in inputs:
            if not isinstance(inp, dict):
                return False
            if inp.get("script_sig_hex", "") != "":
                return False
            wit = inp.get("witness")
            if not isinstance(wit, list) or len(wit) < 2:
                return False
            last_item = wit[-1]
            if not isinstance(last_item, str) or len(last_item) % 2 != 0:
                return False
            try:
                last_b = bytes.fromhex(last_item)
            except ValueError:
                return False
            # Bind trailing witness item strictly to the spent prevout scriptPubKey (P2WPKH or P2WSH)
            prev_spk_hex: str | None = None
            if chain is not None and isinstance(inp.get("prev_txid"), str) and isinstance(inp.get("prev_vout"), int) and not isinstance(inp.get("prev_vout"), bool):
                pout = chain.get_output(inp["prev_txid"], inp["prev_vout"])
                if isinstance(pout, dict) and isinstance(pout.get("script_pubkey_hex"), str):
                    prev_spk_hex = pout["script_pubkey_hex"]
            if prev_spk_hex is None and isinstance(inp.get("prevout_script_pubkey_hex"), str):
                prev_spk_hex = inp["prevout_script_pubkey_hex"]
            if not isinstance(prev_spk_hex, str) or len(prev_spk_hex) % 2 != 0:
                return False
            try:
                prev_spk = bytes.fromhex(prev_spk_hex)
            except ValueError:
                return False
            if not sl.is_witness_program_script(prev_spk):
                try:
                    prev_spk = bytes.fromhex(sl.parse_name_output(prev_spk)["trailing_script_pubkey"])
                except ValueError:
                    return False
            if len(prev_spk) == 22 and prev_spk[:2] == b"\x00\x14":
                if len(wit) != 2 or len(last_b) != 33 or not sl.is_valid_compressed_pubkey(last_item) or sl.hash160(last_b) != prev_spk[2:]:
                    return False
            elif len(prev_spk) == 34 and prev_spk[:2] == b"\x00\x20":
                if not last_b or sl.sha256(last_b) != prev_spk[2:]:
                    return False
            else:
                return False
            saw_sig = False
            for item in wit[:-1]:
                if not isinstance(item, str) or len(item) % 2 != 0:
                    return False
                try:
                    raw = bytes.fromhex(item)
                except ValueError:
                    return False
                parsed = sl.parse_bip66_der_sig(raw)
                if parsed is not None:
                    saw_sig = True
                    if parsed[2] != 0x01:
                        return False
                elif raw not in (b"", b"\x01"):
                    return False
            if not saw_sig:
                return False
        return True

    def _extract_single_use_branch(self, seal: dict[str, Any], spend_tx: dict[str, Any]) -> int | None:
        """Derive single_use_1_of_2 spend branch (0=grantee, 1=issuer) via Bitcoin Script CastToBool (L-12)."""
        try:
            _, exp_ws = sl.compile_script_policy(seal["script_policy"])
        except ValueError:
            return None
        if exp_ws is None:
            return None
        exp_ws_hex = exp_ws.hex()
        inputs = spend_tx.get("inputs")
        if not isinstance(inputs, list):
            return None
        for inp in inputs:
            if inp.get("prev_txid") == seal["txid"] and inp.get("prev_vout") == seal["vout"]:
                if inp.get("script_sig_hex", "") != "":
                    return None
                wit = inp.get("witness", [])
                if not isinstance(wit, list) or len(wit) != 3:
                    return None
                sig_hex, selector, ws_hex = wit[0], wit[1], wit[2]
                if ws_hex != exp_ws_hex or not self._is_der_sighash_all(sig_hex) or not isinstance(selector, str):
                    return None
                try:
                    sel_b = bytes.fromhex(selector)
                except ValueError:
                    return None
                return 1 if sl.cast_to_bool(sel_b) else 0
        return None

    def evaluate_seal(
        self,
        seal: dict[str, Any],
        chain: ChainView,
        required_depth: int = 1,
        journal: FencedJournal | None = None,
        subject_id: str | None = None,
        subject_kind: str = "grant",
        closure_subject: dict[str, Any] | None = None,
    ) -> tuple[str, str | None, dict[str, Any] | None]:
        """Evaluate standard revocable seal enforcing operator_min_depth floor (SPEC-02 §6.1, D17-H02, L4-10/11)."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return "unavailable", cb_err, None
        j_err = self._check_journal(journal)
        if j_err:
            return "unavailable", j_err, None
        if chain.raw.get("node_reachable") is False:
            return "unavailable", "CHAIN_UNHEALTHY", None
        try:
            if seal["script_policy"].get("template") in ("single_use_1_of_2", "guardian_slot_pending"):
                raise ValueError("non-revocable template")
            exp_spk, _ = sl.compile_script_policy(seal["script_policy"])
        except (ValueError, KeyError, TypeError):
            return "unavailable", "CHAIN_SCRIPT_UNSUPPORTED", None
        tx = chain.get_tx(seal["txid"])
        conf_h = self._tx_confirmed_height(tx, chain)
        out = chain.get_output(seal["txid"], seal["vout"]) if tx else None
        if not tx or conf_h is None or not out or out.get("script_pubkey_hex") != exp_spk.hex():
            return "unavailable", "SEAL_UNAVAILABLE", None
        if not self._tx_satisfies_witness_w(tx, chain):
            return "unavailable", "CHAIN_TX_CONSTRUCTION", None
        if out.get("spent_by_txid") or out.get("absent_from_utxo"):
            jw = None
            if journal is not None and (closure_subject is not None or subject_id is not None):
                subj = closure_subject or {"subject_id": subject_id, "subject_kind": subject_kind}
                jw, jw_err = _record_closure_checked(
                    journal,
                    subj,
                    "SEAL_SPENT",
                    observed_at=chain.now,
                    observed_height=chain.tip_height,
                    spend_txid=out.get("spent_by_txid", "0" * 64),
                )
                if jw_err is not None:
                    return "unavailable", jw_err, None
            return "revoked", "SEAL_SPENT", jw
        depth = chain.tip_height - conf_h + 1
        eff_depth = max(required_depth, self.operator_min_depth)
        if depth < eff_depth:
            return "unavailable", "SEAL_UNAVAILABLE", None
        return "unspent", None, None

    def evaluate_single_use_seal(
        self,
        seal: dict[str, Any],
        use_txid: str | None,
        invocation_content_addr: str,
        required_depth: int,
        chain: ChainView,
        journal: FencedJournal | None = None,
        grant_id: str | None = None,
    ) -> tuple[str, str | None, dict[str, Any] | None]:
        """Evaluate single_use_1_of_2 seal deriving spend branch strictly from witness (SPEC-02 §6.2, L4-10/11)."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return "unavailable", cb_err, None
        j_err = self._check_journal(journal)
        if j_err:
            return "unavailable", j_err, None
        if chain.raw.get("node_reachable") is False:
            return "unavailable", "CHAIN_UNHEALTHY", None
        try:
            if seal["script_policy"].get("template") != "single_use_1_of_2":
                raise ValueError("not single_use_1_of_2")
            exp_spk, _ = sl.compile_script_policy(seal["script_policy"])
        except (ValueError, KeyError, TypeError):
            return "unavailable", "CHAIN_SCRIPT_UNSUPPORTED", None
        tx = chain.get_tx(seal["txid"])
        conf_h = self._tx_confirmed_height(tx, chain)
        out = chain.get_output(seal["txid"], seal["vout"]) if tx else None
        if not tx or conf_h is None or not out or out.get("script_pubkey_hex") != exp_spk.hex():
            return "unavailable", "SEAL_UNAVAILABLE", None
        if not self._tx_satisfies_witness_w(tx, chain):
            return "unavailable", "CHAIN_TX_CONSTRUCTION", None

        spent_by = out.get("spent_by_txid")
        if not spent_by and not out.get("absent_from_utxo"):
            return "awaiting_spend", "SEAL_UNAVAILABLE", None

        spend_tx = chain.get_tx(spent_by) if spent_by else None
        branch = self._extract_single_use_branch(seal, spend_tx) if spend_tx else None
        dec_11 = (
            self._decode_opreturn_tx(spend_tx, chain=chain, require_confirmed=False, expected_action="0x11")
            if (branch == 0 and not out.get("absent_from_utxo") and spend_tx is not None)
            else None
        )
        if branch != 0 or out.get("absent_from_utxo") or dec_11 is None:
            jw = None
            if journal is not None and grant_id is not None:
                jw, jw_err = _record_closure_checked(
                    journal,
                    {"subject_id": grant_id, "subject_kind": "grant"},
                    "SEAL_SPENT",
                    observed_at=chain.now,
                    observed_height=chain.tip_height,
                    spend_txid=spent_by or ("0" * 64),
                )
                if jw_err is not None:
                    return "unavailable", jw_err, None
            return "revoked", "SEAL_SPENT", jw

        # Branch 0 (grantee): do NOT permanently close grant_id if grantee legitimately committed a DIFFERENT invocation (G7-05 anti-DoS)!
        assert spend_tx is not None
        if (use_txid is not None and spent_by != use_txid) or dec_11["commitment"] != invocation_content_addr:
            return "revoked", "SEAL_SPENT", None
        if not self._tx_satisfies_witness_w(spend_tx, chain):
            return "unavailable", "CHAIN_TX_CONSTRUCTION", None

        spend_h = self._tx_confirmed_height(spend_tx, chain)
        eff_depth = max(required_depth, self.operator_min_depth)
        if spend_h is None or (chain.tip_height - spend_h + 1) < eff_depth:
            return "pending_confirm", "CHAIN_DEPTH_INSUFFICIENT", None
        return "ready_once", None, None

    # ------------------------------------------------------------------
    # SPEC-03 Name History Walk, Author Verification, Roles, Manifests, Auth, Devices
    # ------------------------------------------------------------------

    def _owner_authorship_status(self, upd: dict[str, Any], prev_upd: dict[str, Any]) -> str:
        """Return 'yes' | 'no' | 'unavailable' for SL-LDGR-007 SIGHASH_ALL owner authorship (D17-B15: never silently drop unknown_unspent_spk!)."""
        if upd.get("op") != "NAME_UPDATE":
            return "no"
        pinp = upd.get("prev_input")
        if not isinstance(pinp, dict):
            return "no"
        if pinp.get("txid") != prev_upd.get("txid") or pinp.get("vout") != prev_upd.get("vout"):
            return "no"
        wit_pol = pinp.get("witness_policy")
        prev_pol = prev_upd.get("owner_policy")
        if (isinstance(wit_pol, dict) and wit_pol.get("kind") == "unknown_unspent_spk") or (
            isinstance(prev_pol, dict) and prev_pol.get("kind") == "unknown_unspent_spk"
        ):
            return "unavailable"
        try:
            wit_spk, _ = sl.compile_script_policy(wit_pol)
            prev_spk, _ = sl.compile_script_policy(prev_pol)
        except (ValueError, KeyError, TypeError):
            return "no"
        if wit_spk != prev_spk:
            return "no"
        sh_bytes = pinp.get("sighash_bytes")
        if not isinstance(sh_bytes, list) or not sh_bytes:
            return "no"
        return "yes" if all(b == 0x01 for b in sh_bytes) else "no"

    def _is_owner_authored_update(self, upd: dict[str, Any], prev_upd: dict[str, Any]) -> bool:
        """Derive SL-LDGR-007 SIGHASH_ALL owner authorship from update's prev_input witness."""
        return self._owner_authorship_status(upd, prev_upd) == "yes"

    @classmethod
    def _check_name_value_disjointness(cls, val_obj: dict[str, Any], owner_policy: dict[str, Any]) -> bool:
        """Enforce SL-IDEN-003: owner_policy x-coordinates, link.* role keys, nostr, and 1-of-1 {"p": H} pins MUST be disjoint (H-19, D14-H04)."""
        used_keys: set[str] = set(cls._extract_policy_pubkeys(owner_policy))
        used_policy_hashes: set[str] = set()
        link = val_obj.get("link", {})
        if isinstance(link, dict):
            for r in ("grant", "cred", "notary", "release"):
                rk = link.get(r)
                if isinstance(rk, str):
                    if not sl.is_valid_xonly_pubkey(rk) or rk in used_keys:
                        return False
                    used_keys.add(rk)
                elif isinstance(rk, dict) and isinstance(rk.get("p"), str):
                    if rk["p"] in used_policy_hashes:
                        return False
                    used_policy_hashes.add(rk["p"])
        nostr = val_obj.get("nostr")
        nostr_pk: str | None = (
            nostr
            if isinstance(nostr, str)
            else (nostr["names"]["_"] if isinstance(nostr, dict) and isinstance(nostr.get("names"), dict) and isinstance(nostr["names"].get("_"), str) else None)
        )
        if nostr_pk is not None:
            if not sl.is_valid_xonly_pubkey(nostr_pk) or nostr_pk in used_keys:
                return False
            used_keys.add(nostr_pk)
        if used_policy_hashes:
            for k in used_keys:
                if sl.sha256(sl.jcs_encode({"m": 1, "pks": [k]})).hex() in used_policy_hashes:
                    return False
        return True

    def _parse_update_value(self, upd: dict[str, Any], expected_name: str) -> tuple[dict[str, Any] | None, str | None]:
        """Parse exact Namecoin output script and validate 520B JCS name value (allow_typed_lf=False), case-fold aliases, & SL-IDEN-003 disjointness."""
        try:
            parsed = sl.parse_name_output(bytes.fromhex(upd["output_script_hex"]))
            exp_spk, _ = sl.compile_script_policy(upd["owner_policy"])
        except (ValueError, KeyError, TypeError):
            return None, "CHAIN_SCRIPT_UNSUPPORTED"
        if parsed.get("name") != expected_name or parsed["trailing_script_pubkey"] != exp_spk.hex():
            return None, "CHAIN_SCRIPT_UNSUPPORTED"
        raw_b = parsed["value"].encode("utf-8")
        ok_j, val_obj = sl.jcs_validate(raw_b, max_bytes=520, allow_typed_lf=False)
        if not ok_j:
            return None, "WIRE_DUPLICATE" if val_obj == "WIRE_DUPLICATE" else "NAME_VALUE_INVALID"
        if any(k not in ("link", "m", "nostr") and k.casefold() in ("link", "m", "nostr") for k in val_obj):
            return None, "WIRE_DUPLICATE"
        if self.enforce_schemas:
            sch_err = validate_against_schema("schemas/name-value.schema.json", val_obj, require_jsonschema=self.require_jsonschema)
            if sch_err is not None:
                return None, "NAME_VALUE_INVALID"
        if not self._check_name_value_disjointness(val_obj, upd["owner_policy"]):
            return None, "NAME_VALUE_INVALID"
        return val_obj, None

    def resolve_name(
        self,
        name: str,
        chain: ChainView,
        expected_owner_policy: dict[str, Any] | None = None,
        expected_registration: dict[str, Any] | None = None,
        require_writer: bool = True,
        require_history: bool = True,
        at_height: int | None = None,
        historical: bool = False,
        allow_unresolved_voluntary_rebind: bool = False,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Resolve a Namecoin name strictly by walking its structured updates[] history (B-9, B-12, D17-B14/B15, L2-13, L4-06/07)."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return None, cb_err
        is_hist = at_height is not None or historical
        raw_cur = chain.get_name(name)
        rec = chain.get_name_for_registration(name, expected_registration, historical=is_hist)
        if not rec or (expected_registration is not None and rec.get("registration") != expected_registration):
            cands = (
                ([raw_cur] if isinstance(raw_cur, dict) else [])
                + ([rec] if isinstance(rec, dict) else [])
                + list(chain.raw.get("name_registrations", {}).get(name, []))
            )
            if any(isinstance(r, dict) and r.get("history_truncated") is True and not r.get("updates") for r in cands):
                return None, "NAME_HISTORY_UNAVAILABLE"
            return None, "NAME_NOT_FOUND" if not rec else "NAME_OWNER_MISMATCH"
        updates = rec.get("updates")
        if not isinstance(updates, list) or not updates:
            return None, "NAME_HISTORY_UNAVAILABLE"
        if require_history:
            if rec.get("history_truncated", False) or len(updates) > self.max_history_steps:
                return None, "NAME_HISTORY_UNAVAILABLE"
            reg = rec.get("registration")
            if (
                not reg
                or updates[0].get("op") != "NAME_FIRSTUPDATE"
                or updates[0].get("txid") != reg.get("txid")
                or updates[0].get("vout") != reg.get("vout")
            ):
                return None, "NAME_HISTORY_UNAVAILABLE"
            # Verify unbroken update chain
            for idx in range(1, len(updates)):
                pinp = updates[idx].get("prev_input")
                if not isinstance(pinp, dict) or pinp.get("txid") != updates[idx - 1].get("txid") or pinp.get("vout") != updates[idx - 1].get("vout"):
                    return None, "NAME_HISTORY_UNAVAILABLE"

        # D18-M08: Cross-check every confirmed update's confirmed_height against active-chain blocks[block_hash]
        for u in updates:
            if u.get("confirmed_height") is not None and self._tx_confirmed_height(u, chain) is None:
                return None, "NAME_HISTORY_UNAVAILABLE"

        # Select target update (tip or historical at_height)
        target_idx: int | None = None
        if at_height is None:
            target_idx = len(updates) - 1
        else:
            for idx, u in enumerate(updates):
                uh = u.get("confirmed_height")
                if uh is not None and uh <= at_height:
                    target_idx = idx
            if target_idx is None:
                return None, "NAME_HISTORY_UNAVAILABLE"

        target_upd = updates[target_idx]

        # Derive name expiry at evaluation height (tip or historical at_height) (SL-LDGR-003)
        eval_h = chain.tip_height if at_height is None else at_height
        target_h = target_upd.get("confirmed_height")
        if target_h is None or eval_h >= target_h + self._name_expiry_blocks(chain):
            return None, "NAME_EXPIRED"

        # D17-B15: Fail closed NAME_HISTORY_UNAVAILABLE if any owner_policy / witness_policy up to eval_h is unknown_unspent_spk
        if isinstance(target_upd.get("owner_policy"), dict) and target_upd["owner_policy"].get("kind") == "unknown_unspent_spk":
            return None, "NAME_HISTORY_UNAVAILABLE"
        try:
            target_owner_spk, _ = sl.compile_script_policy(target_upd["owner_policy"])
        except (ValueError, KeyError, TypeError):
            return None, "CHAIN_SCRIPT_UNSUPPORTED"

        # Derive SIGHASH_ALL owner authorship on target_upd (SL-LDGR-007, H-10 / H-11):
        if require_writer:
            if target_idx == 0:
                writer_ok = bool(target_upd.get("firstupdate_self_funded", False))
            else:
                auth_t = self._owner_authorship_status(updates[target_idx], updates[target_idx - 1])
                if auth_t == "unavailable":
                    return None, "NAME_HISTORY_UNAVAILABLE"
                writer_ok = (
                    auth_t == "yes"
                    and target_owner_spk == sl.compile_script_policy(updates[target_idx - 1]["owner_policy"])[0]
                )
            if not writer_ok:
                return None, "NAME_WRITER_UNVERIFIED"

        # Check expected owner_policy byte-for-byte via ScriptPolicy compilation
        if expected_owner_policy is not None:
            try:
                exp_spk, _ = sl.compile_script_policy(expected_owner_policy)
            except (ValueError, KeyError, TypeError):
                return None, "CHAIN_SCRIPT_UNSUPPORTED"
            if exp_spk != target_owner_spk:
                return None, "NAME_OWNER_MISMATCH"

        val_obj, val_err = self._parse_update_value(target_upd, name)
        if val_err:
            return None, val_err

        # Fail-closed history-based permanent origin detection across confirmed owner-authored same-owner updates <= eval_h (L2-13, L4-06, L1-20)
        hist_origins: set[str] = set()
        for idx_o, u in enumerate(updates):
            uh_o = u.get("confirmed_height")
            if uh_o is None:
                continue
            if at_height is not None and int(uh_o) > at_height:
                continue
            try:
                parsed_u = sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))
            except (ValueError, KeyError, TypeError):
                parsed_u = None
            if not parsed_u or parsed_u.get("name") != name:
                if require_history:
                    return None, "NAME_HISTORY_UNAVAILABLE"
                continue
            # Check authorship & owner_policy continuity BEFORE JCS validation so non-owner/registrar/seller transfers never poison history!
            if idx_o == 0:
                if not u.get("firstupdate_self_funded", False):
                    continue
            else:
                auth_o = self._owner_authorship_status(u, updates[idx_o - 1])
                if auth_o == "unavailable":
                    return None, "NAME_HISTORY_UNAVAILABLE"
                if auth_o != "yes":
                    continue
                try:
                    u_ospk = sl.compile_script_policy(u["owner_policy"])[0]
                    prev_ospk = sl.compile_script_policy(updates[idx_o - 1]["owner_policy"])[0]
                except (ValueError, KeyError, TypeError):
                    continue
                if u_ospk != prev_ospk:
                    continue
            raw_val_s = parsed_u.get("value", "")
            if raw_val_s == "":
                continue
            ok_uj, u_vobj = sl.jcs_validate(raw_val_s.encode("utf-8"), max_bytes=520, allow_typed_lf=False)
            if not ok_uj:
                if require_history:
                    return None, "NAME_VALUE_INVALID"
                continue
            if isinstance(u_vobj.get("link"), dict):
                oid_u = u_vobj["link"].get("origin")
                if isinstance(oid_u, str):
                    hist_origins.add(oid_u)
        if len(hist_origins) > 1:
            return None, "ORIGIN_UNVERIFIED"
        historical_origin_id = next(iter(hist_origins)) if hist_origins else None

        # Derive 0x0b compromise breaks, 0x10 recovery cancels, & 0x13 voluntary rebinds from confirmed owner-authored
        # updates in history (SPEC-02 §5.2, L4-06, L4-07, D17-B15, #2)
        reg_h = int(updates[0]["confirmed_height"]) if updates[0].get("confirmed_height") is not None else 0
        compromised_breaks: list[dict[str, Any]] = []
        recovery_cancels: list[dict[str, Any]] = []
        voluntary_rebinds: list[dict[str, Any]] = []
        for idx, u in enumerate(updates):
            uh_conf = u.get("confirmed_height")
            if uh_conf is None:
                continue
            same_owner = True
            if idx == 0:
                if not u.get("firstupdate_self_funded", False):
                    continue
            else:
                auth_s = self._owner_authorship_status(u, updates[idx - 1])
                if auth_s == "unavailable":
                    slnk_u, bad_u = self._extract_slnk_bytes_strict(u)
                    if at_height is None or int(uh_conf) <= at_height or slnk_u is not None or bad_u:
                        return None, "NAME_HISTORY_UNAVAILABLE"
                    continue
                if auth_s != "yes":
                    continue
                try:
                    same_owner = (
                        sl.compile_script_policy(u["owner_policy"])[0]
                        == sl.compile_script_policy(updates[idx - 1]["owner_policy"])[0]
                    )
                except (ValueError, KeyError, TypeError):
                    same_owner = False
            slnk_b, frame_bad = self._extract_slnk_bytes_strict(u)
            if frame_bad:
                if at_height is None or int(uh_conf) <= at_height:
                    return None, "CHAIN_FRAME_INVALID"
                continue
            if slnk_b is None:
                continue
            try:
                dec = sl.decode_opreturn_with_criticality(slnk_b)
            except ValueError:
                if at_height is None or int(uh_conf) <= at_height:
                    return None, "CHAIN_FRAME_INVALID"
                continue
            if dec.get("critical_scope") == "forward_only":
                if same_owner and (at_height is None or int(uh_conf) <= at_height):
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                continue
            if dec.get("advisory"):
                continue
            if dec["action"] == "0x0b" and (dec["h_c"] > int(uh_conf) or dec["h_c"] < reg_h):
                if at_height is None or int(uh_conf) <= at_height:
                    return None, "CHAIN_FRAME_INVALID"
                continue
            if dec["action"] == "0x13":
                if not same_owner:
                    continue
                voluntary_rebinds.append({
                    "b2_reg_txid": dec["b2_reg_txid"],
                    "b2_reg_vout": dec["b2_reg_vout"],
                    "binding_id": dec["commitment"],
                    "confirmed_height": int(uh_conf),
                    "delay_blocks": dec["delay_blocks"],
                    "txid": u.get("txid"),
                    "update_idx": idx,
                })
                if not allow_unresolved_voluntary_rebind and (at_height is None or int(uh_conf) <= at_height):
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                continue
            if dec["action"] == "0x0b":
                pinp = u.get("prev_input")
                n_in = (
                    {"txid": pinp["txid"], "vout": pinp["vout"]}
                    if isinstance(pinp, dict) and "txid" in pinp and "vout" in pinp
                    else {"txid": u["txid"], "vout": u["vout"]}
                )
                compromised_breaks.append({
                    "h_c": dec["h_c"],
                    "commitment": dec["commitment"],
                    "inclusion_height": int(uh_conf),
                    "name_input": n_in,
                })
            elif dec["action"] == "0x10":
                c_rec: dict[str, Any] = {
                    "binding_id": dec["commitment"],
                    "confirmed_height": int(uh_conf),
                }
                if "block_time" in u and u["block_time"] is not None:
                    c_rec["block_time"] = int(u["block_time"])
                recovery_cancels.append(c_rec)

        return {
            **rec,
            "owner_policy": target_upd["owner_policy"],
            "_value_obj": val_obj,
            "_target_update_idx": target_idx,
            "_target_confirmed_height": target_h,
            "_is_historical": (at_height is not None),
            "_name": name,
            "_historical_origin_id": historical_origin_id,
            "_compromised_breaks": compromised_breaks,
            "_recovery_cancels": recovery_cancels,
            "_voluntary_rebinds": voluntary_rebinds,
            "_mempool_updates": list(rec.get("mempool_updates", [])),
        }, None

    def resolve_role_policy(
        self,
        name_rec: dict[str, Any],
        role: str,
        presented_role_policy: dict[str, Any] | None = None,
        recent_block_height: int | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Resolve link.<role> and derive owner_policy + role continuity across updates[] & live mempool (B-9, A-5, H-25, H5)."""
        updates = name_rec.get("updates", [])
        target_name = name_rec.get("_name", "")
        baseline_entry = None
        baseline_owner_spk: bytes | None = None
        has_baseline = False
        owner_changed = False
        role_changed = False
        if recent_block_height is not None and updates:
            for u in updates:
                uh = u.get("confirmed_height")
                if uh is None:
                    continue
                vobj, verr = self._parse_update_value(u, target_name)
                if verr:
                    return None, verr
                assert vobj is not None
                cur_entry = vobj.get("link", {}).get(role)
                cur_ospk, _ = sl.compile_script_policy(u["owner_policy"])
                if uh <= recent_block_height or not has_baseline:
                    baseline_entry = cur_entry
                    baseline_owner_spk = cur_ospk
                    has_baseline = True
                else:
                    if cur_ospk != baseline_owner_spk:
                        owner_changed = True
                    elif _role_entry_canonical_hash(cur_entry) != _role_entry_canonical_hash(baseline_entry):
                        role_changed = True
        elif updates and not name_rec.get("_is_historical", False) and name_rec.get("_mempool_updates"):
            baseline_entry = name_rec.get("_value_obj", {}).get("link", {}).get(role)
            baseline_owner_spk, _ = sl.compile_script_policy(updates[-1]["owner_policy"])
            has_baseline = True
        if updates and not name_rec.get("_is_historical", False):
            # Check locally observed mempool OP_NAME_UPDATE accelerator (incl. chained M1 -> M2 mempool updates, L4-16)
            last_confirmed = updates[-1]
            mempool_list = [mu for mu in name_rec.get("_mempool_updates", []) if isinstance(mu, dict)]
            for mu in mempool_list:
                if mu.get("unparseable"):
                    return None, "NAME_HISTORY_UNAVAILABLE"
            verified_chain_by_op: dict[tuple[str, int], dict[str, Any]] = {
                (last_confirmed["txid"], int(last_confirmed["vout"])): last_confirmed
            }
            visited_mu: set[int] = set()
            progressed = True
            while progressed:
                progressed = False
                for m_idx, mu in enumerate(mempool_list):
                    if m_idx in visited_mu:
                        continue
                    pinp_m = mu.get("prev_input")
                    if not isinstance(pinp_m, dict) or not isinstance(pinp_m.get("txid"), str) or not isinstance(pinp_m.get("vout"), int):
                        continue
                    parent_u = verified_chain_by_op.get((pinp_m["txid"], int(pinp_m["vout"])))
                    if parent_u is None:
                        continue
                    auth_m = self._owner_authorship_status(mu, parent_u)
                    if auth_m == "unavailable":
                        return None, "NAME_HISTORY_UNAVAILABLE"
                    if auth_m != "yes":
                        continue
                    visited_mu.add(m_idx)
                    progressed = True
                    try:
                        parsed_m = sl.parse_name_output(bytes.fromhex(mu["output_script_hex"]))
                    except (ValueError, KeyError, TypeError):
                        return None, "CHAIN_SCRIPT_UNSUPPORTED"
                    if parsed_m.get("name") != target_name:
                        return None, "CHAIN_SCRIPT_UNSUPPORTED"
                    if baseline_owner_spk is not None and parsed_m["trailing_script_pubkey"] != baseline_owner_spk.hex():
                        owner_changed = True
                    else:
                        ok_mj, mvobj = sl.jcs_validate(parsed_m["value"].encode("utf-8"), max_bytes=520, allow_typed_lf=False)
                        if not ok_mj:
                            return None, "NAME_VALUE_INVALID"
                        m_entry = mvobj.get("link", {}).get(role) if isinstance(mvobj.get("link"), dict) else None
                        if has_baseline and _role_entry_canonical_hash(m_entry) != _role_entry_canonical_hash(baseline_entry):
                            role_changed = True
                    if isinstance(mu.get("txid"), str) and isinstance(mu.get("vout"), int):
                        verified_chain_by_op[(mu["txid"], int(mu["vout"]))] = mu
        if owner_changed:
            return None, "NAME_OWNER_MISMATCH"
        if role_changed:
            return None, "NAME_ROLE_CHANGED"

        link = name_rec.get("_value_obj", {}).get("link", {})
        entry = link.get(role)
        if entry is None:
            return None, "NAME_ROLE_CHANGED"
        if isinstance(entry, str):
            resolved = {"m": 1, "pks": [entry]}
        else:
            if not isinstance(entry, dict) or "p" not in entry or presented_role_policy is None or sl.sha256(sl.jcs_encode(presented_role_policy)).hex() != entry["p"]:
                return None, "WIRE_SIGNATURE"
            resolved = _normalize_policy(presented_role_policy)
            # SL-IDEN-003: Verify revealed {"p": H} policy keys are disjoint from owner_policy, other direct link.* keys, dormant {"p": H} pins, & nostr
            other_direct: set[str] = set(self._extract_policy_pubkeys(name_rec.get("owner_policy")))
            other_pin_hashes: set[str] = set()
            for r_other in ("grant", "cred", "notary", "release"):
                if r_other != role:
                    ro_val = link.get(r_other)
                    if isinstance(ro_val, str):
                        other_direct.add(ro_val)
                    elif isinstance(ro_val, dict) and isinstance(ro_val.get("p"), str):
                        other_pin_hashes.add(ro_val["p"])
            nostr_v = name_rec.get("_value_obj", {}).get("nostr")
            if isinstance(nostr_v, str):
                other_direct.add(nostr_v)
            elif isinstance(nostr_v, dict) and isinstance(nostr_v.get("names"), dict) and isinstance(nostr_v["names"].get("_"), str):
                other_direct.add(nostr_v["names"]["_"])
            rpks = resolved.get("pks", [])
            if not set(rpks).isdisjoint(other_direct) or any(
                sl.sha256(sl.jcs_encode({"m": 1, "pks": [k]})).hex() in other_pin_hashes for k in rpks
            ):
                return None, "NAME_VALUE_INVALID"
        if presented_role_policy is not None and _normalize_policy(presented_role_policy) != resolved:
            return None, "WIRE_SIGNATURE"
        return resolved, None

    def _first_role_change_height(
        self,
        name_rec: dict[str, Any],
        role: str,
        recent_block_height: int | None,
        chain: ChainView,
    ) -> int | None:
        """Return confirmed height of the first link.<role> change after `recent_block_height` (or tip+1 on mempool rotation) for A->B->A epoch scoping."""
        if recent_block_height is None:
            return None
        updates = name_rec.get("updates", [])
        target_name = name_rec.get("_name", "")
        baseline_entry = None
        has_baseline = False
        for u in updates:
            uh = u.get("confirmed_height")
            if uh is None:
                continue
            vobj, verr = self._parse_update_value(u, target_name)
            if verr or vobj is None:
                return None
            cur_entry = vobj.get("link", {}).get(role)
            if int(uh) <= recent_block_height or not has_baseline:
                baseline_entry = cur_entry
                has_baseline = True
            elif _role_entry_canonical_hash(cur_entry) != _role_entry_canonical_hash(baseline_entry):
                return int(uh)
        return chain.tip_height + 1

    def _resolve_historical_role_policy(
        self,
        name_rec: dict[str, Any],
        role: str,
        presented_role_policy: dict[str, Any] | None,
        at_height: int | None,
    ) -> dict[str, Any] | None:
        """Resolve link.<role> active at historical block height `at_height` (without recency diff) for H-4 authentication."""
        if at_height is None:
            return None
        updates = name_rec.get("updates", [])
        target_name = name_rec.get("_name", "")
        target_u = None
        for u in updates:
            uh = u.get("confirmed_height")
            if uh is not None and uh <= at_height:
                target_u = u
        if target_u is None:
            return None
        vobj, verr = self._parse_update_value(target_u, target_name)
        if verr or vobj is None:
            return None
        entry = vobj.get("link", {}).get(role)
        if entry is None:
            return None
        if isinstance(entry, str):
            resolved = {"m": 1, "pks": [entry]}
        else:
            if not isinstance(entry, dict) or "p" not in entry or presented_role_policy is None:
                return None
            if sl.sha256(sl.jcs_encode(presented_role_policy)).hex() != entry["p"]:
                return None
            resolved = _normalize_policy(presented_role_policy)
        if presented_role_policy is not None and _normalize_policy(presented_role_policy) != resolved:
            return None
        return resolved

    def _policy_compromised_cutoff(
        self,
        nrec: dict[str, Any],
        issuer_pin: dict[str, Any],
        role: str,
        resolved_policy: dict[str, Any],
        chain: ChainView,
    ) -> int | None:
        """Reconstruct seallink-credential-break/1 from on-chain 0x0b frames and return min(h_c) or None (BLK-6: registration-bound, survives cold owner_policy rotation)."""
        if role not in ("cred", "notary", "grant", "release"):
            return None
        issuer_reg_pin = {
            "name": issuer_pin["name"],
            "registration": issuer_pin["registration"],
        }
        norm_pol = _normalize_policy(resolved_policy)
        upds_n = nrec.get("updates", [])
        reg_h = int(upds_n[0]["confirmed_height"]) if (upds_n and upds_n[0].get("confirmed_height") is not None) else 0
        min_hc: int | None = None
        for brk in nrec.get("_compromised_breaks", []):
            if brk["h_c"] < reg_h or brk["h_c"] > brk["inclusion_height"]:
                continue
            cand_break = {
                "compromised_policy": norm_pol,
                "genesis": chain.genesis,
                "h_c": brk["h_c"],
                "issuer": issuer_reg_pin,
                "name_input": brk["name_input"],
                "role": role,
                "type": "seallink-credential-break/1",
            }
            if sl.signing_digest(cand_break).hex() == brk["commitment"]:
                min_hc = brk["h_c"] if min_hc is None else min(min_hc, brk["h_c"])
        return min_hc

    def _is_policy_compromised_at(
        self,
        nrec: dict[str, Any],
        issuer_pin: dict[str, Any],
        role: str,
        resolved_policy: dict[str, Any],
        anchor_height: int,
        chain: ChainView,
    ) -> bool:
        min_hc = self._policy_compromised_cutoff(nrec, issuer_pin, role, resolved_policy, chain)
        return min_hc is not None and anchor_height >= min_hc

    @staticmethod
    def _origin_bundle_references_reg(ob: Any, reg: dict[str, Any]) -> bool:
        if not isinstance(ob, dict):
            return False

        def _item_reg(item: Any) -> Any:
            if isinstance(item, dict):
                return item.get("registration")
            if isinstance(item, (bytes, bytearray)):
                ok_b, parsed_b = sl.jcs_validate(bytes(item), max_bytes=16384)
                if ok_b and isinstance(parsed_b, dict):
                    return parsed_b.get("registration")
            return None

        return _item_reg(ob.get("name_binding")) == reg or any(
            _item_reg(item) == reg
            for lst_k in ("recovery_bindings", "voluntary_rebind_bindings")
            for item in (ob.get(lst_k, []) if isinstance(ob.get(lst_k), list) else [])
        )

    def _verify_rebound_pin(
        self,
        nrec: dict[str, Any],
        expected_pin: dict[str, Any],
        origin_bundle: dict[str, Any] | None,
        chain: ChainView,
        journal: FencedJournal | None = None,
        *,
        name_and_reg_only: bool = False,
        at_height: int | None = None,
        at_time: int | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        enforce_origin_if_bound: bool = True,
        forbid_ward: bool = False,
    ) -> str | None:
        """Universal origin/ward/end/rebind gate for name-resolving entrypoints (D17-B04, Blind Spot #4, L1-09/10)."""
        rebs = nrec.get("_voluntary_rebinds", [])
        if at_height is not None:
            rebs = [ev for ev in rebs if ev["confirmed_height"] <= at_height]
        hist_oid = nrec.get("_historical_origin_id")
        ob = origin_bundle
        if isinstance(hist_oid, str) and isinstance(origin_bundles_by_oid, dict) and hist_oid in origin_bundles_by_oid:
            ob = origin_bundles_by_oid[hist_oid]
        elif ob is None and isinstance(origin_bundles_by_oid, dict):
            for cand_ob in origin_bundles_by_oid.values():
                if self._origin_bundle_references_reg(cand_ob, expected_pin["registration"]):
                    ob = cand_ob
                    break
        has_bound_ob = ob is not None and self._origin_bundle_references_reg(ob, expected_pin["registration"])
        if not rebs and not (enforce_origin_if_bound and (isinstance(hist_oid, str) or has_bound_ob)):
            return None
        if ob is None:
            return "ORIGIN_STATUS_INCOMPLETE" if rebs else "ORIGIN_UNVERIFIED"
        wst, oerr = self.verify_origin_and_status(ob, chain, journal=journal, at_height=at_height, at_time=at_time)
        if oerr:
            return oerr
        assert wst is not None
        if isinstance(hist_oid, str) and wst["origin_id"] != hist_oid:
            return "ORIGIN_UNVERIFIED"
        if forbid_ward and wst["capacity"] == "ward":
            return "WARD_AUTONOMOUS_FORBIDDEN"
        eb = wst.get("effective_binding", wst["binding"])
        matched = (eb["name"] == expected_pin["name"] and eb["registration"] == expected_pin["registration"]) if name_and_reg_only else _name_pin_equal(eb, expected_pin)
        if not matched:
            return "ORIGIN_BINDING_INVALID"
        return None

    def verify_issuer_role_at_height(
        self,
        issuer_pin: dict[str, Any],
        env: dict[str, Any],
        role: str,
        anchor_height: int,
        chain: ChainView,
        *,
        resolve_at_tip: bool = False,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        require_custody_chain: bool = False,
        at_time: int | None = None,
    ) -> str | None:
        """Authoritatively verify an object's signatures against issuer's link.<role> + policy-scoped 0x0b h_c cutoff + universal origin gate (M-1, D17-B04, D17-H06, L4-10/11)."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return cb_err
        j_err = self._check_journal(journal)
        if j_err:
            return j_err
        eval_h_opt = None if resolve_at_tip else anchor_height
        nrec, nerr = self.resolve_name(
            issuer_pin["name"],
            chain,
            expected_owner_policy=issuer_pin["owner_policy"],
            expected_registration=issuer_pin["registration"],
            require_writer=True,
            require_history=True,
            at_height=eval_h_opt,
            allow_unresolved_voluntary_rebind=(origin_bundle is not None),
        )
        if nerr:
            return nerr
        assert nrec is not None
        if require_custody_chain:
            upds_cc = nrec.get("updates", [])
            t_idx_cc = int(nrec.get("_target_update_idx", len(upds_cc) - 1))
            for k_cc in range(1, t_idx_cc + 1):
                st_cc = self._owner_authorship_status(upds_cc[k_cc], upds_cc[k_cc - 1])
                assert st_cc != "unavailable"
                if st_cc != "yes":
                    return "NAME_WRITER_UNVERIFIED"
        rb_err = self._verify_rebound_pin(
            nrec,
            issuer_pin,
            origin_bundle,
            chain,
            journal,
            at_height=eval_h_opt,
            at_time=at_time,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err:
            return rb_err
        rpol, rerr = self.resolve_role_policy(nrec, role, issuer_pin.get("role_policy"))
        if rerr:
            return rerr
        assert rpol is not None
        pol_sha = _policy_sha256(rpol)
        role_subj: dict[str, Any] = {
            "name": issuer_pin["name"],
            "policy_sha256": pol_sha,
            "registration": issuer_pin["registration"],
            "role": role,
            "subject_kind": "role",
        }
        # M-1: Check policy- & cutoff-scoped durable role closure BEFORE signature checks (never blocks < h_c or successor policy B!)
        if journal is not None:
            ex_cl = journal.lookup_closure(role_subj, cause="CRED_ISSUER_CLOSED")
            if ex_cl is not None:
                ex_hc = ex_cl.get("subject", {}).get("cutoff_height")
                if ex_hc is None or anchor_height >= int(ex_hc):
                    return "CRED_ISSUER_CLOSED"
        min_hc = self._policy_compromised_cutoff(nrec, issuer_pin, role, rpol, chain)
        if min_hc is not None and anchor_height >= min_hc:
            if journal is not None:
                _, jw_err = _record_closure_checked(
                    journal,
                    {**role_subj, "cutoff_height": min_hc},
                    "CRED_ISSUER_CLOSED",
                    observed_at=chain.now,
                    observed_height=chain.tip_height,
                )
                if jw_err is not None:
                    return jw_err
            return "CRED_ISSUER_CLOSED"
        ok_sig, scode = sl.verify_signature_set(
            sl.signing_digest(env["payload"]),
            env.get("signatures", {}),
            expected_policy=rpol,
            obj_type=env["payload"]["type"],
        )
        if not ok_sig:
            return scode
        return None

    @staticmethod
    def _collect_role_key_sets(name_rec: dict[str, Any], man: dict[str, Any]) -> list[set[str]]:
        """Collect BIP-340 x-only key sets across owner_policy, link.*, manifest.role_policies, and nostr (SL-IDEN-003, D14-H04)."""
        vobj = name_rec.get("_value_obj", {})
        role_sets: list[set[str]] = []
        owner_xs = Tier1Verifier._extract_policy_pubkeys(name_rec.get("owner_policy"))
        if owner_xs:
            role_sets.append(owner_xs)
        link = vobj.get("link", {})
        rp_map = man.get("role_policies", {})
        for rname in ("grant", "cred", "notary", "release"):
            rk = link.get(rname)
            if isinstance(rk, str):
                role_sets.append({rk})
            elif isinstance(rk, dict) and "p" in rk and isinstance(rp_map, dict) and rname in rp_map:
                if sl.sha256(sl.jcs_encode(rp_map[rname])).hex() == rk["p"]:
                    role_sets.append(set(rp_map[rname].get("pks", [])))
        nostr = vobj.get("nostr")
        if isinstance(nostr, str):
            role_sets.append({nostr})
        elif isinstance(nostr, dict) and isinstance(nostr.get("names"), dict) and isinstance(nostr["names"].get("_"), str):
            role_sets.append({nostr["names"]["_"]})
        return role_sets

    @staticmethod
    def _collect_dormant_role_pin_hashes(name_rec: dict[str, Any]) -> set[str]:
        """Collect all dormant 1-of-1/m-of-n {"p": H} policy hashes from link.* (SL-IDEN-003)."""
        link = name_rec.get("_value_obj", {}).get("link", {})
        if not isinstance(link, dict):
            return set()
        return {
            link[r]["p"]
            for r in ("grant", "cred", "notary", "release")
            if isinstance(link.get(r), dict) and isinstance(link[r].get("p"), str)
        }

    def _verify_set_entry_proof_core(
        self,
        entry_proof: dict[str, Any] | None,
        *,
        set_key: str,
        entry_type: str,
        owner_name: str,
        man: dict[str, Any],
        chain: ChainView,
        unpinned_err: str,
        pin_mismatch_err: str,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
        """Unified seallink-set-head/1 + fixed-depth salted sparse Merkle entry proof verification (SPEC-03 §3.1)."""
        set_pin = man.get("sets", {}).get(set_key)
        if not isinstance(set_pin, dict) or not isinstance(entry_proof, dict):
            return None, None, unpinned_err
        if set(entry_proof.keys()) != {"head", "entry", "proof"}:
            return None, None, "WIRE_MEMBER"
        ok_h, h_res = self._verify_object_wire(entry_proof["head"], expected_type="seallink-set-head/1")
        if not ok_h:
            return None, None, h_res
        ok_e, e_res = self._verify_object_wire(entry_proof["entry"], expected_type=entry_type)
        if not ok_e:
            return None, None, e_res
        if self.enforce_schemas:
            perr = validate_against_schema(
                "common.schema.json#/$defs/SetEntryMerkleProof",
                entry_proof["proof"],
                require_jsonschema=self.require_jsonschema,
            )
            if perr is not None:
                return None, None, perr
        if (
            h_res.get("set_kind") != set_key
            or sl.content_addr(h_res) != set_pin["sha256"]
            or h_res["seq"] != set_pin["seq"]
            or h_res["network"] != chain.network
            or h_res["owner"] != owner_name
            or e_res["network"] != chain.network
            or e_res["owner"] != owner_name
        ):
            return None, None, pin_mismatch_err
        exp_depth = sl.SALTED_SET_DEPTHS[set_key]
        proof = entry_proof["proof"]
        leaf_digest = sl.signing_digest(e_res).hex()
        if (
            len(proof.get("steps", [])) != exp_depth
            or proof.get("leaf_digest") != leaf_digest
            or proof.get("root") != h_res["merkle_root"]
            or not sl.verify_merkle_proof(proof, max_steps=exp_depth)
        ):
            return None, None, pin_mismatch_err
        return h_res, e_res, None

    def _verify_salted_set_entry_proof(
        self,
        entry_proof: dict[str, Any] | None,
        *,
        set_key: str,
        entry_type: str,
        owner_name: str,
        expected_alg: str,
        expected_key: str,
        name_rec: dict[str, Any],
        man: dict[str, Any],
        chain: ChainView,
        required_depth: int,
        unpinned_err: str,
        pin_mismatch_err: str,
        journal: FencedJournal | None = None,
        expected_rp_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Verify fixed-depth (16-step) size-hiding salted sparse Merkle auth/device entry proof & durable seal state (SPEC-03 §3.1/§5)."""
        _, e_res, perr = self._verify_set_entry_proof_core(
            entry_proof,
            set_key=set_key,
            entry_type=entry_type,
            owner_name=owner_name,
            man=man,
            chain=chain,
            unpinned_err=unpinned_err,
            pin_mismatch_err=pin_mismatch_err,
        )
        if perr is not None or e_res is None:
            return None, perr
        entry_alg = e_res.get("alg", "bip340")
        if (
            entry_alg != expected_alg
            or e_res["key"] != expected_key
            or e_res.get("rp_id") != expected_rp_id
        ):
            return None, unpinned_err
        # SL-IDEN-003: Disclosed BIP-340 auth/device key MUST be disjoint from owner_policy, all link.* role keys (incl. dormant {"p": H}), and nostr
        if entry_alg == "bip340":
            for rset in self._collect_role_key_sets(name_rec, man):
                if e_res["key"] in rset:
                    return None, "NAME_VALUE_INVALID"
            dormant_pins = self._collect_dormant_role_pin_hashes(name_rec)
            if dormant_pins and sl.sha256(sl.jcs_encode({"m": 1, "pks": [e_res["key"]]})).hex() in dormant_pins:
                return None, "NAME_VALUE_INVALID"
        seal_subj = {"outpoint": {"txid": e_res["seal"]["txid"], "vout": e_res["seal"]["vout"]}, "subject_kind": "seal"}
        if journal is not None and journal.lookup_closure(seal_subj) is not None:
            return None, "SEAL_SPENT"
        _, serr, _ = self.evaluate_seal(
            e_res["seal"], chain, required_depth=required_depth, journal=journal, closure_subject=seal_subj
        )
        if serr:
            return None, serr
        return e_res, None

    def verify_set_entry(
        self,
        entry_proof: dict[str, Any] | None,
        set_kind: str,
        owner_name: str,
        chain: ChainView,
        *,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        owner_manifest: dict[str, Any] | None = None,
        journal: FencedJournal | None = None,
        expected_registration: dict[str, Any] | None = None,
        expected_owner_policy: dict[str, Any] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        required_depth: int | None = None,
        record_manifest_head: bool = True,
    ) -> VerifierResult:
        """Unified chain-anchored set-entry verification across auth/devices/certs/members (SPEC-03 §3.1)."""
        entry_types = {
            "auth": "seallink-auth-entry/1",
            "devices": "seallink-device-entry/1",
            "certs": "seallink-cert-entry/1",
            "members": "seallink-member-entry/1",
        }
        if set_kind not in entry_types:
            return VerifierResult("REFUSE", "WIRE_MEMBER")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        has_ob = origin_bundle is not None or bool(origin_bundles_by_oid)
        nrec, nerr = self.resolve_name(
            owner_name,
            chain,
            expected_owner_policy=expected_owner_policy,
            expected_registration=expected_registration,
            allow_unresolved_voluntary_rebind=has_ob,
        )
        if nerr:
            return VerifierResult("REFUSE", nerr)
        assert nrec is not None
        rb_err = self._verify_rebound_pin(
            nrec,
            {"name": owner_name, "registration": nrec["registration"], "owner_policy": nrec["owner_policy"]},
            origin_bundle,
            chain,
            journal,
            name_and_reg_only=(expected_owner_policy is None),
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=(set_kind != "certs"),
        )
        if rb_err:
            return VerifierResult("REFUSE", rb_err)
        pres_m: dict[str, dict[str, Any]] = (
            {owner_name: owner_manifest} if owner_manifest is not None else dict(presented_manifests or {})
        )
        man, merr = self.resolve_manifest(owner_name, nrec, pres_m, chain, journal, record_head=False)
        if merr:
            return VerifierResult("REFUSE", merr)
        assert man is not None
        h_res, e_res, perr = self._verify_set_entry_proof_core(
            entry_proof,
            set_key=set_kind,
            entry_type=entry_types[set_kind],
            owner_name=owner_name,
            man=man,
            chain=chain,
            unpinned_err="MANIFEST_MISMATCH",
            pin_mismatch_err="MANIFEST_MISMATCH",
        )
        if perr:
            return VerifierResult("REFUSE", perr)
        assert h_res is not None and e_res is not None
        if set_kind in ("auth", "devices") and e_res.get("alg", "bip340") == "bip340":
            for rset in self._collect_role_key_sets(nrec, man):
                if e_res["key"] in rset:
                    return VerifierResult("REFUSE", "NAME_VALUE_INVALID")
            dormant_pins = self._collect_dormant_role_pin_hashes(nrec)
            if dormant_pins and sl.sha256(sl.jcs_encode({"m": 1, "pks": [e_res["key"]]})).hex() in dormant_pins:
                return VerifierResult("REFUSE", "NAME_VALUE_INVALID")
        if "seal" in e_res:
            s_subj = {"outpoint": {"txid": e_res["seal"]["txid"], "vout": e_res["seal"]["vout"]}, "subject_kind": "seal"}
            if journal is not None and journal.lookup_closure(s_subj) is not None:
                return VerifierResult("REFUSE", "SEAL_SPENT")
            _, serr, _ = self.evaluate_seal(
                e_res["seal"],
                chain,
                required_depth=required_depth if required_depth is not None else self.operator_min_depth,
                journal=journal,
                closure_subject=s_subj,
            )
            if serr:
                return VerifierResult("REFUSE", serr)
        if record_manifest_head:
            mh_err = self._commit_manifest_head(owner_name, nrec, man, chain, journal)
            if mh_err:
                return VerifierResult("REFUSE", mh_err)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={"entry": e_res, "head": h_res, "merkle_root": h_res["merkle_root"], "set_kind": set_kind},
        )

    def _commit_manifest_head(
        self,
        name: str,
        name_rec: dict[str, Any],
        man: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal | None,
    ) -> str | None:
        """Persist monotonic manifest-head watermark & removed_sets strictly AFTER authentication (SPEC-03 §3, D18-B09)."""
        if journal is None:
            return None
        target_h = sl.content_addr(man)
        target_s = man["seq"]
        reg_key = _outpoint_key(name_rec["registration"])
        cur_sets = man.get("sets", {}) if isinstance(man.get("sets"), dict) else {}
        prev = journal.manifest_heads.get((name, reg_key))
        prev_active = False
        if prev is not None:
            prev_txid = prev.get("anchoring_txid")
            if prev_txid is not None:
                prev_tx = chain.get_tx(prev_txid)
                in_upd = any(
                    u.get("txid") == prev_txid and u.get("confirmed_height") is not None
                    for u in name_rec.get("updates", [])
                )
                prev_active = in_upd or (self._tx_confirmed_height(prev_tx, chain) is not None)
            else:
                prev_active = bool(prev.get("anchoring_txid_active", True))
        upds_m = name_rec.get("updates", [])
        t_idx = name_rec.get("_target_update_idx", len(upds_m) - 1)
        t_upd = upds_m[t_idx] if upds_m else None
        if t_upd is not None and t_upd.get("confirmed_height") is not None:
            anch_txid = t_upd["txid"]
            new_removed: dict[str, int] = dict(prev.get("removed_sets", {})) if prev is not None else {}
            if prev_active and prev is not None:
                for sk, ppin in prev.get("sets", {}).items():
                    if sk not in cur_sets:
                        new_removed[sk] = max(int(ppin["seq"]), int(new_removed.get(sk, 0)))
            need_write = (
                prev is None
                or not prev_active
                or prev["seq"] != target_s
                or prev["sha256"] != target_h
                or new_removed != prev.get("removed_sets", {})
            )
            if need_write:
                mh_body: dict[str, Any] = {
                    "anchoring_txid": anch_txid,
                    "manifest_sha256": target_h,
                    "name": name,
                    "registration": copy.deepcopy(name_rec["registration"]),
                    "seq": target_s,
                }
                if cur_sets:
                    mh_body["sets"] = copy.deepcopy(cur_sets)
                if new_removed:
                    mh_body["removed_sets"] = new_removed
                _, j_err = _append_journal_checked(journal, "manifest-head", mh_body)
                if j_err:
                    return j_err
        return None

    def resolve_manifest(
        self,
        name: str,
        name_rec: dict[str, Any],
        presented_manifests: dict[str, dict[str, Any]],
        chain: ChainView,
        journal: FencedJournal | None = None,
        *,
        record_head: bool = True,
    ) -> tuple[dict[str, Any] | None, str | None]:
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return None, cb_err
        j_err = self._check_journal(journal)
        if j_err:
            return None, j_err
        m_pin = name_rec.get("_value_obj", {}).get("m")
        if not isinstance(m_pin, dict) or "h" not in m_pin or "s" not in m_pin:
            return None, "MANIFEST_UNAVAILABLE"
        target_h = m_pin["h"]
        target_s = m_pin["s"]
        man = presented_manifests.get(target_h) or presented_manifests.get(name) or chain.raw.get("manifests", {}).get(target_h)
        if man is None:
            return None, "MANIFEST_UNAVAILABLE"
        ok_m, m_res = self._verify_object_wire(man, expected_type="seallink-manifest/1")
        if not ok_m:
            return None, m_res
        man = m_res
        if sl.content_addr(man) != target_h:
            return None, "MANIFEST_MISMATCH"
        if man.get("owner") != name or man.get("network") != chain.network or man.get("seq") != target_s:
            return None, "MANIFEST_MISMATCH"
        # Full role-key disjointness across owner_policy, link.*, manifest.role_policies, dormant {"p": H} pins, and nostr (SL-IDEN-003, L1-17)
        seen_all: set[str] = set()
        for rset in self._collect_role_key_sets(name_rec, man):
            if not seen_all.isdisjoint(rset):
                return None, "NAME_VALUE_INVALID"
            seen_all |= rset
        link_m = name_rec.get("_value_obj", {}).get("link", {})
        rp_map_m = man.get("role_policies", {}) if isinstance(man.get("role_policies"), dict) else {}
        dormant_unrevealed: set[str] = set()
        if isinstance(link_m, dict):
            for rname in ("grant", "cred", "notary", "release"):
                rk = link_m.get(rname)
                if isinstance(rk, dict) and isinstance(rk.get("p"), str):
                    if not (rname in rp_map_m and sl.sha256(sl.jcs_encode(rp_map_m[rname])).hex() == rk["p"]):
                        dormant_unrevealed.add(rk["p"])
        if dormant_unrevealed:
            for k in seen_all:
                if sl.sha256(sl.jcs_encode({"m": 1, "pks": [k]})).hex() in dormant_unrevealed:
                    return None, "NAME_VALUE_INVALID"

        reg_key = _outpoint_key(name_rec["registration"])
        cur_sets = man.get("sets", {}) if isinstance(man.get("sets"), dict) else {}
        prev_active = False
        prev: dict[str, Any] | None = None
        if journal is not None and (name, reg_key) in journal.manifest_heads:
            prev = journal.manifest_heads[(name, reg_key)]
            # SL-IDEN-008 (D17-H10): Durable removal marks ALWAYS apply even across chain reorgs!
            for sk, rem_seq in prev.get("removed_sets", {}).items():
                if sk in cur_sets and cur_sets[sk]["seq"] <= int(rem_seq):
                    return None, "MANIFEST_ROLLBACK"
            prev_txid = prev.get("anchoring_txid")
            if prev_txid is not None:
                prev_tx = chain.get_tx(prev_txid)
                in_upd = any(
                    u.get("txid") == prev_txid and u.get("confirmed_height") is not None
                    for u in name_rec.get("updates", [])
                )
                prev_active = in_upd or (self._tx_confirmed_height(prev_tx, chain) is not None)
            else:
                prev_active = bool(prev.get("anchoring_txid_active", True))
            if prev_active:
                if target_s < prev["seq"] or (target_s == prev["seq"] and target_h != prev["sha256"]):
                    return None, "MANIFEST_ROLLBACK"
                for sk, ppin in prev.get("sets", {}).items():
                    if sk in cur_sets:
                        cpin = cur_sets[sk]
                        if cpin["seq"] < ppin["seq"] or (cpin["seq"] == ppin["seq"] and cpin["sha256"] != ppin["sha256"]):
                            return None, "MANIFEST_ROLLBACK"
        if record_head and journal is not None:
            j_err = self._commit_manifest_head(name, name_rec, man, chain, journal)
            if j_err:
                return None, j_err
        return man, None

    def verify_auth_challenge(
        self,
        challenge_env: dict[str, Any] | bytes,
        chain: ChainView,
        journal: FencedJournal,
        service_id: str,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        *,
        auth_proof: dict[str, Any] | None = None,
        expected_audience: str | None = None,
        expected_channel_binding: str | None = None,
        expected_registration: dict[str, Any] | None = None,
        expected_rp_id: str | None = None,
        expected_origin_hosts: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> VerifierResult:
        ok, res = self._verify_object_wire(challenge_env, expected_type="seallink-auth-challenge/1")
        if not ok:
            return VerifierResult("REFUSE", res)
        challenge_env = res
        p = res["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or p["network"] != self.pinned_network or p["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        # L5-M17: Enforce monotonic UTC clock_watermark unconditionally even on provisional (unnamed) auth!
        c_raw = chain.raw
        now_chk = c_raw.get("now")
        wm_chk = c_raw.get("clock_watermark")
        assert self.binding_profile is not None
        if (
            not isinstance(now_chk, int)
            or isinstance(now_chk, bool)
            or (wm_chk is not None and (not isinstance(wm_chk, int) or isinstance(wm_chk, bool) or now_chk < wm_chk))
            or (not self.binding_profile.is_regtest and c_raw.get("clock_source") == "regtest_deterministic")
        ):
            return VerifierResult("REFUSE", "CHAIN_CLOCK_ERROR")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        nonce = p["nonce"]
        rec = journal.auth_nonces.get(nonce)
        exp_aud = expected_audience if expected_audience is not None else (rec.get("audience") if rec is not None else None)
        exp_cb = expected_channel_binding if expected_channel_binding is not None else (rec.get("channel_binding") if rec is not None else None)
        # Service-recorded service_id, purpose == "auth-challenge" (L5-M17), issued_at, expires_at, audience, and channel_binding
        if (
            p["service_id"] != service_id
            or rec is None
            or rec.get("used", False)
            or rec.get("purpose") != "auth-challenge"
            or nonce in journal.nonces
            or rec.get("service_id") != service_id
            or p.get("audience") != exp_aud
            or p.get("channel_binding") != exp_cb
            or "issued_at" not in rec
            or "expires_at" not in rec
            or p["issued_at"] != int(rec["issued_at"])
            or p["expires_at"] != int(rec["expires_at"])
            or p["expires_at"] <= p["issued_at"]
        ):
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
        if (
            (p["expires_at"] - p["issued_at"]) > 120
            or chain.now < p["issued_at"]
            or chain.now >= p["expires_at"]
        ):
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_EXPIRED")
        sig_rp_id: str | None = None
        exp_hosts: frozenset[str] | None = frozenset(expected_origin_hosts) if expected_origin_hosts is not None else None
        exp_auth_pol: dict[str, Any] = {"alg": p["auth_alg"], "m": 1, "pks": [p["auth_pubkey"]]}
        if p["auth_alg"] in sl.FIDO2_ALGS:
            sig_rp_id = p.get("rp_id")
            eff_exp_rp = expected_rp_id if expected_rp_id is not None else self.expected_rp_id
            # D17-H19 / L4-23 / L3-51: Explicit expected_rp_id OR strict service_id hostname match (SPEC-03 §5)!
            rp_ok = (
                isinstance(sig_rp_id, str)
                and sl.is_valid_rp_id(sig_rp_id)
                and ((sig_rp_id == eff_exp_rp) if eff_exp_rp is not None else _rp_id_matches_service(sig_rp_id, service_id))
            )
            if not rp_ok:
                return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
            assert isinstance(sig_rp_id, str)
            exp_auth_pol["rp_id"] = sig_rp_id
            # D17-H17 / D18-H01: Exact origin (host + effective port) binding, forbidding *.localhost!
            if exp_hosts is None:
                svc_o = _service_expected_origin_entry(service_id, allow_http_localhost=(sig_rp_id == "localhost"))
                svc_h = _parse_service_host(service_id, allow_http_localhost=(sig_rp_id == "localhost"))
                if svc_o is not None and svc_h is not None and (svc_h == sig_rp_id or (sig_rp_id != "localhost" and svc_h.endswith("." + sig_rp_id))):
                    exp_hosts = frozenset({svc_o})
                elif eff_exp_rp is not None:
                    exp_hosts = frozenset({eff_exp_rp})
        ok_sig, code_sig = sl.verify_signature_set(
            sl.signing_digest(p),
            challenge_env["signatures"],
            expected_policy=exp_auth_pol,
            obj_type="seallink-auth-challenge/1",
            allowed_origins=self.allowed_fido2_origins,
            expected_hosts=exp_hosts,
        )
        if not ok_sig:
            return VerifierResult("REFUSE", code_sig)
        out_details: dict[str, Any] = {}
        if "name" in p:
            obs_err = self.check_chain_observation(chain, risk_class=2)
            if obs_err:
                return VerifierResult("REFUSE", obs_err)
            has_ob = origin_bundle is not None or bool(origin_bundles_by_oid)
            nrec, nerr = self.resolve_name(
                p["name"],
                chain,
                expected_registration=expected_registration,
                allow_unresolved_voluntary_rebind=has_ob,
            )
            if nerr:
                return VerifierResult("REFUSE", nerr)
            assert nrec is not None
            rb_err_a = self._verify_rebound_pin(
                nrec,
                {"name": p["name"], "registration": nrec["registration"], "owner_policy": nrec["owner_policy"]},
                origin_bundle,
                chain,
                journal,
                name_and_reg_only=True,
                origin_bundles_by_oid=origin_bundles_by_oid,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err_a:
                return VerifierResult("REFUSE", rb_err_a)
            man, merr = self.resolve_manifest(p["name"], nrec, presented_manifests or {}, chain, journal, record_head=False)
            if merr:
                return VerifierResult("REFUSE", merr)
            assert man is not None
            matched_a, aerr = self._verify_salted_set_entry_proof(
                auth_proof,
                set_key="auth",
                entry_type="seallink-auth-entry/1",
                owner_name=p["name"],
                expected_alg=p["auth_alg"],
                expected_key=p["auth_pubkey"],
                name_rec=nrec,
                man=man,
                chain=chain,
                required_depth=self.operator_min_depth,
                unpinned_err="AUTH_KEY_UNPINNED",
                pin_mismatch_err="AUTH_KEY_UNPINNED",
                journal=journal,
                expected_rp_id=sig_rp_id,
            )
            if aerr:
                return VerifierResult("REFUSE", aerr)
            assert matched_a is not None
            if not sl.check_signature_set_presence(challenge_env["signatures"], matched_a.get("presence")):
                return VerifierResult("REFUSE", "WIRE_SIGNATURE")
            mh_err = self._commit_manifest_head(p["name"], nrec, man, chain, journal)
            if mh_err:
                return VerifierResult("REFUSE", mh_err)
            out_details["name"] = p["name"]
            out_details["registration"] = copy.deepcopy(nrec["registration"])
            out_details["owner_policy"] = copy.deepcopy(nrec["owner_policy"])
        jw, jw_err = _append_journal_checked(
            journal,
            "nonce",
            {
                "expires_at": p["expires_at"],
                "invocation_id": sl.object_id(p),
                "nonce": nonce,
                "scope": "auth",
            },
        )
        if jw_err:
            return VerifierResult("REFUSE", jw_err)
        rec["used"] = True
        return VerifierResult("ADMIT", None, outcome="executed", journal_writes=[jw], details=out_details)

    def verify_auth_upgrade(
        self,
        upgrade_env: dict[str, Any] | bytes,
        expected_service_id: str,
        expected_provisional_auth_pubkey: str,
        chain: ChainView,
        journal: FencedJournal,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        *,
        expected_provisional_auth_alg: str = "bip340",
        expected_provisional_rp_id: str | None = None,
        expected_rp_id: str | None = None,
        expected_origin_hosts: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
        auth_proof: dict[str, Any] | None = None,
        expected_audience: str | None = None,
        expected_account_id: str | None = None,
        expected_channel_binding: str | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> VerifierResult:
        """Verify atomic seallink-auth-upgrade/1 binding a confirmed registration to a provisional cell (SPEC-03 §5)."""
        ok, res = self._verify_object_wire(upgrade_env, expected_type="seallink-auth-upgrade/1")
        if not ok:
            return VerifierResult("REFUSE", res)
        upgrade_env = res
        p = res["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or p["network"] != self.pinned_network or p["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        # L5-M17: Monotonic UTC clock check
        c_raw = chain.raw
        now_chk = c_raw.get("now")
        wm_chk = c_raw.get("clock_watermark")
        assert self.binding_profile is not None
        if (
            not isinstance(now_chk, int)
            or isinstance(now_chk, bool)
            or (wm_chk is not None and (not isinstance(wm_chk, int) or isinstance(wm_chk, bool) or now_chk < wm_chk))
            or (not self.binding_profile.is_regtest and c_raw.get("clock_source") == "regtest_deterministic")
        ):
            return VerifierResult("REFUSE", "CHAIN_CLOCK_ERROR")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        nonce = p["nonce"]
        rec = journal.auth_nonces.get(nonce)
        exp_aud = expected_audience if expected_audience is not None else (rec.get("audience") if rec is not None else None)
        exp_cb = expected_channel_binding if expected_channel_binding is not None else (rec.get("channel_binding") if rec is not None else None)
        # Require service-issued challenge nonce with purpose == "auth-upgrade" (L5-M17)
        if (
            p["service_id"] != expected_service_id
            or rec is None
            or rec.get("used", False)
            or rec.get("purpose") != "auth-upgrade"
            or rec.get("service_id") != expected_service_id
            or "issued_at" not in rec
            or "expires_at" not in rec
            or p["issued_at"] != int(rec["issued_at"])
            or p["expires_at"] != int(rec["expires_at"])
            or p["expires_at"] <= p["issued_at"]
            or p.get("audience") != exp_aud
            or p.get("channel_binding") != exp_cb
            or (expected_account_id is not None and p["account_id"] != expected_account_id)
            or nonce in journal.nonces
        ):
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
        if (
            p["auth_alg"] != expected_provisional_auth_alg
            or p["auth_pubkey"] != expected_provisional_auth_pubkey
            or (expected_provisional_rp_id is not None and p.get("rp_id") != expected_provisional_rp_id)
        ):
            return VerifierResult("REFUSE", "AUTH_KEY_UNPINNED")
        if (p["expires_at"] - p["issued_at"]) > 120 or chain.now < p["issued_at"] or chain.now >= p["expires_at"]:
            return VerifierResult("REFUSE", "AUTH_CHALLENGE_EXPIRED")
        up_rp_id: str | None = None
        exp_hosts: frozenset[str] | None = frozenset(expected_origin_hosts) if expected_origin_hosts is not None else None
        exp_up_pol: dict[str, Any] = {"alg": expected_provisional_auth_alg, "m": 1, "pks": [expected_provisional_auth_pubkey]}
        if expected_provisional_auth_alg in sl.FIDO2_ALGS:
            up_rp_id = p.get("rp_id")
            eff_exp_rp = expected_rp_id if expected_rp_id is not None else self.expected_rp_id
            # D17-H19 / L4-23 / L3-51: Explicit expected_rp_id OR strict service_id hostname match!
            rp_ok = (
                isinstance(up_rp_id, str)
                and sl.is_valid_rp_id(up_rp_id)
                and ((up_rp_id == eff_exp_rp) if eff_exp_rp is not None else _rp_id_matches_service(up_rp_id, expected_service_id))
            )
            if not rp_ok:
                return VerifierResult("REFUSE", "AUTH_CHALLENGE_INVALID")
            assert isinstance(up_rp_id, str)
            exp_up_pol["rp_id"] = up_rp_id
            if exp_hosts is None:
                svc_o = _service_expected_origin_entry(expected_service_id, allow_http_localhost=(up_rp_id == "localhost"))
                svc_h = _parse_service_host(expected_service_id, allow_http_localhost=(up_rp_id == "localhost"))
                if svc_o is not None and svc_h is not None and (svc_h == up_rp_id or (up_rp_id != "localhost" and svc_h.endswith("." + up_rp_id))):
                    exp_hosts = frozenset({svc_o})
                elif eff_exp_rp is not None:
                    exp_hosts = frozenset({eff_exp_rp})
        ok_sig, code_sig = sl.verify_signature_set(
            sl.signing_digest(p),
            upgrade_env["signatures"],
            expected_policy=exp_up_pol,
            obj_type="seallink-auth-upgrade/1",
            allowed_origins=self.allowed_fido2_origins,
            expected_hosts=exp_hosts,
        )
        if not ok_sig:
            return VerifierResult("REFUSE", code_sig)
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        has_ob = origin_bundle is not None or bool(origin_bundles_by_oid)
        nrec, nerr = self.resolve_name(
            p["name"],
            chain,
            allow_unresolved_voluntary_rebind=has_ob,
        )
        if nerr:
            return VerifierResult("REFUSE", nerr)
        assert nrec is not None
        if nrec.get("registration", {}).get("txid") != p["firstupdate_txid"]:
            return VerifierResult("REFUSE", "NAME_OWNER_MISMATCH")
        fu_h = nrec["updates"][0].get("confirmed_height")
        if fu_h is None or chain.tip_height - int(fu_h) + 1 < self.operator_min_depth:
            return VerifierResult("REFUSE", "CHAIN_DEPTH_INSUFFICIENT")
        rb_err = self._verify_rebound_pin(
            nrec,
            {"name": p["name"], "registration": nrec["registration"], "owner_policy": nrec["owner_policy"]},
            origin_bundle,
            chain,
            journal,
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err:
            return VerifierResult("REFUSE", rb_err)
        man, merr = self.resolve_manifest(p["name"], nrec, presented_manifests or {}, chain, journal, record_head=False)
        if merr:
            return VerifierResult("REFUSE", merr)
        assert man is not None
        matched_u, aerr = self._verify_salted_set_entry_proof(
            auth_proof,
            set_key="auth",
            entry_type="seallink-auth-entry/1",
            owner_name=p["name"],
            expected_alg=expected_provisional_auth_alg,
            expected_key=expected_provisional_auth_pubkey,
            name_rec=nrec,
            man=man,
            chain=chain,
            required_depth=self.operator_min_depth,
            unpinned_err="AUTH_KEY_UNPINNED",
            pin_mismatch_err="AUTH_KEY_UNPINNED",
            journal=journal,
            expected_rp_id=up_rp_id,
        )
        if aerr:
            return VerifierResult("REFUSE", aerr)
        assert matched_u is not None
        if not sl.check_signature_set_presence(upgrade_env["signatures"], matched_u.get("presence")):
            return VerifierResult("REFUSE", "WIRE_SIGNATURE")
        mh_err = self._commit_manifest_head(p["name"], nrec, man, chain, journal)
        if mh_err:
            return VerifierResult("REFUSE", mh_err)
        jw, jw_err = _append_journal_checked(
            journal,
            "nonce",
            {
                "expires_at": p["expires_at"],
                "invocation_id": sl.object_id(p),
                "nonce": nonce,
                "scope": "auth",
            },
        )
        if jw_err:
            return VerifierResult("REFUSE", jw_err)
        rec["used"] = True
        return VerifierResult(
            "ADMIT", None, outcome="executed", journal_writes=[jw], details={"upgraded_name": p["name"], "account_id": p["account_id"]}
        )

    def verify_owner_command(
        self,
        cmd_env: dict[str, Any] | bytes,
        device_proof: dict[str, Any] | None,
        is_foreign_service: bool,
        chain: ChainView,
        *,
        trust_root_pin: dict[str, Any] | None = None,
        owner_manifest: dict[str, Any] | None = None,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        expected_target_executor: str | None = None,
        expected_rp_id: str | None = None,
        record_nonce: bool = True,
    ) -> VerifierResult:
        """Verify seallink-owner-command/1 with mandatory trust-root NamePin, target_executor, FencedJournal, and FIDO2 RP binding (L3-27, L5-M14, D17-B13)."""
        ok, res = self._verify_object_wire(cmd_env, expected_type="seallink-owner-command/1")
        if not ok:
            return VerifierResult("REFUSE", res)
        cmd_env = res
        if is_foreign_service:
            return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
        p = res["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or p["network"] != self.pinned_network or p["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        # L3-27 / L5-M14: Mandatory expected_target_executor, journal, and trust_root_pin (fail closed if omitted!)
        if not expected_target_executor or p["target_executor"] != expected_target_executor:
            return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        if journal is None:
            return VerifierResult("REFUSE", "JOURNAL_LOST")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        if p["nonce"] in journal.nonces:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
        if not (p["iat"] <= chain.now < p["exp"]):
            return VerifierResult("REFUSE", "INVOKE_TIME_INVALID")
        if (
            not isinstance(trust_root_pin, dict)
            or trust_root_pin.get("name") != p["owner"]
            or "registration" not in trust_root_pin
            or "owner_policy" not in trust_root_pin
        ):
            return VerifierResult("REFUSE", "NAME_OWNER_MISMATCH")
        sig_pol = cmd_env["signatures"]["policy"]
        sig_pks = sig_pol["pks"]
        sig_alg = sig_pol.get("alg", "bip340")
        if len(sig_pks) != 1 or sig_pol["m"] != 1:
            return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
        dev_pk = sig_pks[0]
        has_ob = origin_bundle is not None or bool(origin_bundles_by_oid)
        nrec, nerr = self.resolve_name(
            p["owner"],
            chain,
            expected_owner_policy=trust_root_pin["owner_policy"],
            expected_registration=trust_root_pin["registration"],
            require_writer=True,
            require_history=True,
            allow_unresolved_voluntary_rebind=has_ob,
        )
        if nerr:
            return VerifierResult("REFUSE", nerr)
        assert nrec is not None
        rb_err = self._verify_rebound_pin(
            nrec,
            trust_root_pin,
            origin_bundle,
            chain,
            journal,
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err:
            return VerifierResult("REFUSE", rb_err)
        pres_m: dict[str, dict[str, Any]] = (
            {p["owner"]: owner_manifest} if owner_manifest is not None else dict(presented_manifests or {})
        )
        man, merr = self.resolve_manifest(p["owner"], nrec, pres_m, chain, journal, record_head=False)
        if merr:
            return VerifierResult("REFUSE", merr)
        assert man is not None
        matched, derr = self._verify_salted_set_entry_proof(
            device_proof,
            set_key="devices",
            entry_type="seallink-device-entry/1",
            owner_name=p["owner"],
            expected_alg=sig_alg,
            expected_key=dev_pk,
            name_rec=nrec,
            man=man,
            chain=chain,
            required_depth=self.operator_min_depth,
            unpinned_err="DEVICE_UNAUTHORIZED",
            pin_mismatch_err="MANIFEST_MISMATCH",
            journal=journal,
            expected_rp_id=sig_pol.get("rp_id"),
        )
        if derr:
            return VerifierResult("REFUSE", derr)
        assert matched is not None
        if p["level"] > matched["ceiling"]:
            return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
        # D17-B13 / D18-H01: Bind FIDO2 owner-command rp_id & exact origin host strictly (never clear expected_hosts when allowed_fido2_origins is non-empty)!
        if sig_alg in sl.FIDO2_ALGS or matched.get("alg") in sl.FIDO2_ALGS:
            eff_rp = expected_rp_id or self.expected_rp_id
            ok_fs, fscode = (
                sl.verify_signature_set(
                    sl.signing_digest(p),
                    cmd_env["signatures"],
                    expected_policy={"alg": matched["alg"], "m": 1, "pks": [matched["key"]], "rp_id": eff_rp},
                    obj_type="seallink-owner-command/1",
                    required_presence=matched.get("presence"),
                    allowed_origins=self.allowed_fido2_origins,
                    expected_hosts=frozenset({eff_rp}),
                )
                if (eff_rp and sl.is_valid_rp_id(eff_rp) and matched.get("rp_id") == eff_rp)
                else (False, "WIRE_SIGNATURE")
            )
            if not ok_fs:
                return VerifierResult("REFUSE", fscode)
        mh_err = self._commit_manifest_head(p["owner"], nrec, man, chain, journal)
        if mh_err:
            return VerifierResult("REFUSE", mh_err)
        j_writes: list[dict[str, Any]] = []
        if record_nonce:
            jw, jw_err = _append_journal_checked(
                journal,
                "nonce",
                {
                    "expires_at": p["exp"],
                    "invocation_id": sl.object_id(p),
                    "nonce": p["nonce"],
                    "scope": "owner-command",
                },
            )
            if jw_err:
                return VerifierResult("REFUSE", jw_err)
            j_writes.append(jw)
        return VerifierResult(
            "ADMIT", None, outcome="executed", journal_writes=j_writes, details={"device_alg": sig_alg, "device_label": matched["label"]}
        )

    # ------------------------------------------------------------------
    # SPEC-04 Origin, Status Spine, Guardianship, and Full Name Recovery
    # ------------------------------------------------------------------

    def _verify_guardian_incoming_assent(
        self,
        grec: dict[str, Any],
        assents_by_target: dict[str, dict[str, Any]],
        chain: ChainView,
        at_height: int | None = None,
        *,
        journal: FencedJournal | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        ref_time: int | None = None,
    ) -> bool:
        """Verify incoming guardian's seallink-assent/1 against link.grant + 0x0b break + universal origin gate + freshness (SL-ORIG-007, L3-14, L1-09)."""
        gp_rec = grec["payload"]
        gid = sl.object_id(gp_rec)
        g_assent = assents_by_target.get(gid)
        if g_assent is None:
            return False
        ok_w, ga_res = self._verify_object_wire(g_assent, expected_type="seallink-assent/1")
        if not ok_w or "signatures" not in ga_res:
            return False
        g_assent = ga_res
        ap = g_assent["payload"]
        gpin = gp_rec["guardian"]
        if (
            ap.get("target_type") != "seallink-guardian/1"
            or ap.get("target_id") != gid
            or ap.get("party_name") != gpin["name"]
            or ap.get("network") != gp_rec["network"]
            or ap.get("genesis") != gp_rec["genesis"]
            or ap["expires_at"] <= ap["issued_at"]
            or (ap["expires_at"] - ap["issued_at"]) > 259200
        ):
            return False
        if ref_time is not None:
            lag_slack = self.binding_profile.block_time_lag_slack_seconds if self.binding_profile is not None else 0
            if not (ap["issued_at"] <= ref_time + lag_slack and ref_time < ap["expires_at"]):
                return False
        gnrec, gerr = self.resolve_name(
            gpin["name"],
            chain,
            expected_owner_policy=gpin["owner_policy"],
            expected_registration=gpin["registration"],
            at_height=at_height,
            allow_unresolved_voluntary_rebind=bool(origin_bundles_by_oid),
        )
        if gerr or gnrec is None:
            return False
        # Universal origin/ward/end/0x0c gate on incoming guardian (SPEC-04 §3.1: ONLY autonomous actors may hold slots!)
        rb_err = self._verify_rebound_pin(
            gnrec,
            gpin,
            None,
            chain,
            journal,
            at_height=at_height,
            at_time=ref_time,
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err:
            return False
        gpol, rerr = self.resolve_role_policy(gnrec, "grant", g_assent["signatures"]["policy"])
        if rerr or gpol is None:
            return False
        eval_h_g = chain.tip_height if at_height is None else at_height
        g_role_subj = {
            "name": gpin["name"],
            "policy_sha256": _policy_sha256(gpol),
            "registration": gpin["registration"],
            "role": "grant",
            "subject_kind": "role",
        }
        if journal is not None:
            g_ex = journal.lookup_closure(g_role_subj, cause="CRED_ISSUER_CLOSED")
            if g_ex is not None:
                g_hc = g_ex.get("subject", {}).get("cutoff_height")
                if g_hc is None or eval_h_g >= int(g_hc):
                    return False
        if self._is_policy_compromised_at(gnrec, gpin, "grant", gpol, eval_h_g, chain):
            return False
        ok_s, _ = sl.verify_signature_set(
            sl.signing_digest(ap),
            g_assent["signatures"],
            expected_policy=gpol,
            obj_type="seallink-assent/1",
        )
        return ok_s

    @staticmethod
    def _extract_policy_pubkeys(pol: Any) -> set[str]:
        """Extract normalized 32-byte x-coordinate public key hex strings referenced anywhere in a ScriptPolicy / BranchKeySpec (M-9, SL-LDGR-004)."""
        out: set[str] = set()
        if not isinstance(pol, dict):
            return out

        def _norm_pk(k: str) -> str:
            return k[2:] if (len(k) == 66 and k[:2] in ("02", "03")) else k

        pk = pol.get("pk")
        if isinstance(pk, str):
            out.add(_norm_pk(pk))
        pks = pol.get("pks")
        if isinstance(pks, list):
            for k in pks:
                if isinstance(k, str):
                    out.add(_norm_pk(k))
        keys = pol.get("keys")
        if isinstance(keys, dict):
            for v in keys.values():
                if isinstance(v, str):
                    out.add(_norm_pk(v))
                elif isinstance(v, dict):
                    out.update(Tier1Verifier._extract_policy_pubkeys(v))
        return out

    def _check_emancipation_handover(
        self,
        ward_name: str,
        registration: dict[str, Any],
        initial_owner_policy: dict[str, Any],
        subject_new_owner_policy: dict[str, Any] | None,
        chain: ChainView,
        *,
        active_binding: dict[str, Any] | None = None,
        at_height: int | None = None,
        cap_confirmed_height: int | None = None,
        last_recovery_promo_height: int | None = None,
        last_recovery_promo_time: int | None = None,
        majority_cutoff_reached: bool = False,
        opened_majority: int | None = None,
        pre_trigger_pks: set[str] | None = None,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Derive unified Decision 1B emancipation handover strictly from ward name.updates[] (R2G-02, R2G-04, B-13, H-5, M-9).

        Transition to State 4 (autonomous) ALWAYS requires cryptographically authenticated
        subject_new_owner_policy disjoint from ALL pre-emancipation guardian pubkeys via either:
          - Confirmed seallink-capacity/1 (subject_new_owner_policy != None) + handover transfer (>= cap_confirmed_height) + SIGHASH_ALL self-update, OR
          - Confirmed dual_party_delayed 0x0c recovery (active_binding.seq >= 2, fresh disjoint owner_policy, taking effect AT/AFTER
            the emancipation trigger: h_promo >= cap_confirmed_height OR t_promo >= opened_majority) + SIGHASH_ALL self-update.
        Calendar majority T alone NEVER transitions to State 4 without capacity/1 or post-trigger 0x0c recovery.
        Returns `(True, current_subject_owner_policy)` on verified State 4 transition, else `(False, None)`.
        """
        init_spk, _ = sl.compile_script_policy(initial_owner_policy)
        target_spk = sl.compile_script_policy(subject_new_owner_policy)[0] if subject_new_owner_policy else None
        forbidden_pks = self._extract_policy_pubkeys(initial_owner_policy) | (pre_trigger_pks or set())
        eval_h = chain.tip_height if at_height is None else at_height
        rec = chain.get_name_for_registration(ward_name, registration, historical=(at_height is not None))
        if not rec or rec.get("registration") != registration or not isinstance(rec.get("updates"), list):
            return False, None
        updates = [u for u in rec["updates"] if u.get("confirmed_height") is not None and u["confirmed_height"] <= eval_h]
        if len(updates) < 2:
            return False, None
        latest_owner = updates[-1].get("owner_policy")
        try:
            latest_spk, _ = sl.compile_script_policy(latest_owner)
        except (ValueError, KeyError, TypeError):
            return False, None
        latest_pks = self._extract_policy_pubkeys(latest_owner)
        if latest_spk == init_spk or not latest_pks or not latest_pks.isdisjoint(forbidden_pks):
            return False, None

        # Case 1 (Decision 1B / H-5 / M-9): Confirmed post-trigger dual_party_delayed 0x0c recovery (seq >= 2) with fresh disjoint owner_policy + self-update
        cap_ok = (
            cap_confirmed_height is not None
            and last_recovery_promo_height is not None
            and last_recovery_promo_height >= cap_confirmed_height
        )
        maj_ok = (
            majority_cutoff_reached
            and opened_majority is not None
            and last_recovery_promo_time is not None
            and last_recovery_promo_time >= opened_majority
        )
        rec_order_ok = cap_ok or maj_ok
        if active_binding is not None and active_binding.get("seq", 1) >= 2 and rec_order_ok:
            try:
                b_spk, _ = sl.compile_script_policy(active_binding["owner_policy"])
            except (ValueError, KeyError, TypeError):
                b_spk = b""
            b_pks = self._extract_policy_pubkeys(active_binding["owner_policy"])
            if b_spk and b_spk != init_spk and b_pks and b_pks.isdisjoint(forbidden_pks):
                for j in range(1, len(updates)):
                    if self._is_owner_authored_update(updates[j], updates[j - 1]):
                        try:
                            s_spk, _ = sl.compile_script_policy(updates[j]["owner_policy"])
                        except (ValueError, KeyError, TypeError):
                            continue
                        if s_spk == b_spk and all(
                            self._is_owner_authored_update(updates[k], updates[k - 1]) for k in range(j, len(updates))
                        ):
                            return True, copy.deepcopy(latest_owner)

        # Case 2 (Decision 1B / H-5 / M-9): Confirmed seallink-capacity/1 committing fresh disjoint subject_new_owner_policy + handover transfer (>= h_cap) + self-update
        target_pks = self._extract_policy_pubkeys(subject_new_owner_policy) if subject_new_owner_policy else set()
        if target_spk is not None and target_spk != init_spk and target_pks and target_pks.isdisjoint(forbidden_pks) and len(updates) >= 3:
            for idx in range(1, len(updates)):
                u_xfer = updates[idx]
                if cap_confirmed_height is not None and u_xfer["confirmed_height"] < cap_confirmed_height:
                    continue
                try:
                    u_spk, _ = sl.compile_script_policy(u_xfer["owner_policy"])
                except (ValueError, KeyError, TypeError):
                    continue
                if u_spk != target_spk:
                    continue
                if not self._is_owner_authored_update(u_xfer, updates[idx - 1]):
                    continue
                if not target_pks.isdisjoint(self._extract_policy_pubkeys(updates[idx - 1].get("owner_policy"))):
                    continue
                for j in range(idx + 1, len(updates)):
                    u_subj = updates[j]
                    if self._is_owner_authored_update(u_subj, updates[j - 1]):
                        try:
                            s_spk, _ = sl.compile_script_policy(u_subj["owner_policy"])
                        except (ValueError, KeyError, TypeError):
                            continue
                        if s_spk == target_spk and all(
                            self._is_owner_authored_update(updates[k], updates[k - 1]) for k in range(j, len(updates))
                        ):
                            return True, copy.deepcopy(latest_owner)
        return False, None

    @staticmethod
    def _tx_spends_outpoint(tx: dict[str, Any] | None, outpoint: dict[str, Any]) -> bool:
        if not tx or not isinstance(tx.get("inputs"), list):
            return False
        txid, vout = outpoint.get("txid"), outpoint.get("vout")
        return any(
            isinstance(i, dict) and i.get("prev_txid") == txid and i.get("prev_vout") == vout
            for i in tx["inputs"]
        )

    @staticmethod
    def _is_0x0e_guardian_csv_branch(
        spend_tx: dict[str, Any],
        pending_outpoint: dict[str, Any],
        pending_policy: dict[str, Any],
        delay_blocks: int,
    ) -> bool:
        """Verify 0x0e spends pending_outpoint via real P2WSH CSV <guardian> witness + BIP-68 sequence (R3 H4, R2-L-02)."""
        inputs = spend_tx.get("inputs")
        if not isinstance(inputs, list):
            return False
        _, exp_ws = sl.compile_script_policy(pending_policy)
        assert exp_ws is not None
        exp_ws_hex = exp_ws.hex()
        for inp in inputs:
            if not isinstance(inp, dict):
                continue
            if inp.get("prev_txid") != pending_outpoint["txid"] or inp.get("prev_vout") != pending_outpoint["vout"]:
                continue
            if inp.get("script_sig_hex", "") != "":
                return False
            # Mandatory BIP-68 block-based relative locktime >= delay_blocks (R2-L-02)
            if "sequence" not in inp or isinstance(inp["sequence"], bool):
                return False
            try:
                seq = int(inp["sequence"])
            except (ValueError, TypeError):
                return False
            if (seq & (1 << 31)) != 0 or (seq & (1 << 22)) != 0 or (seq & 0xFFFF) < delay_blocks:
                return False
            wit = inp.get("witness")
            # Strict 4-item P2WSH CSV branch witness: [sig, inner_sel=FALSE, outer_sel=FALSE, witnessScript]
            if not isinstance(wit, list) or len(wit) != 4 or wit[-1] != exp_ws_hex:
                return False
            if not Tier1Verifier._is_der_sighash_all(wit[0]):
                return False
            try:
                return not (sl.cast_to_bool(bytes.fromhex(wit[-2])) or sl.cast_to_bool(bytes.fromhex(wit[-3])))
            except ValueError:
                return False
        return False

    def _is_trusted_origin_issuer(self, issuer_pin: dict[str, Any]) -> bool:
        """Match trusted origin issuer by (name, registration) surviving routine cold owner_policy rotation (D17-H06)."""
        return any(_same_actor_reg(issuer_pin, pin) for pin in self.trusted_origin_issuer_pins)

    @staticmethod
    def _binding_history_ok_until(nrec: dict[str, Any] | None, cutoff_h: int) -> bool:
        """Return True iff name registration history is untruncated through `cutoff_h` (P0-4 `first_error_height`)."""
        return isinstance(nrec, dict) and (
            not nrec.get("history_truncated", False)
            or (
                isinstance(nrec.get("first_error_height"), int)
                and not isinstance(nrec.get("first_error_height"), bool)
                and nrec["first_error_height"] > cutoff_h
            )
        )

    def _check_b2_onchain_invariant(
        self,
        b2_name: str,
        b2_reg: dict[str, Any],
        b2_spk_hex: str,
        h_13: int,
        check_until_h: int,
        origin_id: str,
        chain: ChainView,
        *,
        allow_origin_at_exact: str | None = None,
    ) -> str:
        """Purely on-chain B_2 invariant check on [h_13, check_until_h] (no off-chain B_2 JSON required! #2 / D17-B01)."""
        b2_nrec = chain.get_name_for_registration(b2_name, b2_reg, historical=True)
        if b2_nrec is None:
            return "invalid"
        if not self._binding_history_ok_until(b2_nrec, check_until_h):
            return "incomplete"
        raw_updates = b2_nrec.get("updates", [])
        updates = [u for u in raw_updates if u.get("confirmed_height") is not None and int(u["confirmed_height"]) <= check_until_h]
        if not updates:
            return "invalid"
        for idx, u in enumerate(updates):
            uh = int(u["confirmed_height"])
            if idx > 0:
                prev_h = int(updates[idx - 1]["confirmed_height"])
                if uh >= prev_h + self._name_expiry_blocks(chain):
                    return "invalid"
                auth_st = self._owner_authorship_status(u, updates[idx - 1])
                if auth_st == "unavailable":
                    return "incomplete"
                if auth_st != "yes":
                    return "invalid"
            if uh >= h_13:
                try:
                    if sl.compile_script_policy(u["owner_policy"])[0].hex() != b2_spk_hex:
                        return "invalid"
                except (ValueError, KeyError, TypeError):
                    return "invalid"
            try:
                parsed_u = sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))
            except (ValueError, KeyError, TypeError):
                return "invalid"
            if parsed_u.get("name") != b2_name:
                return "invalid"
            raw_v = parsed_u.get("value", "")
            if raw_v != "":
                ok_v, vobj = sl.jcs_validate(raw_v.encode("utf-8"), max_bytes=520, allow_typed_lf=False)
                if not ok_v:
                    return "invalid"
                if isinstance(vobj.get("link"), dict) and "origin" in vobj["link"]:
                    if allow_origin_at_exact is None or uh < check_until_h or vobj["link"]["origin"] != allow_origin_at_exact:
                        return "invalid"
        if check_until_h >= int(updates[-1]["confirmed_height"]) + self._name_expiry_blocks(chain):
            return "invalid"
        return "valid"

    def _validate_b2_invariant(
        self,
        cand: dict[str, Any],
        chain: ChainView,
        h_13: int,
        check_until_h: int,
        origin_id: str,
        *,
        allow_origin_at_exact: str | None = None,
    ) -> tuple[str, int | None]:
        """Verify B_2 registration, T_offer consent_utxo, and full on-chain invariant (including owner_policy invariance from offer_idx through check_until_h)."""
        b2_nrec = chain.get_name_for_registration(cand["name"], cand["registration"], historical=True)
        if b2_nrec is None:
            return "invalid", None
        if not self._binding_history_ok_until(b2_nrec, check_until_h):
            return "incomplete", None
        raw_updates = [u for u in b2_nrec.get("updates", []) if u.get("confirmed_height") is not None]
        b2_spk = sl.compile_script_policy(cand["owner_policy"])[0]
        consent_op = cand["consent_outpoint"]
        offer_idx: int | None = None
        for idx, u in enumerate(raw_updates):
            if u.get("txid") == consent_op["txid"]:
                offer_idx = idx
                break
        if offer_idx is None or offer_idx < 1:
            return "invalid", None
        u_offer = raw_updates[offer_idx]
        h_offer = int(u_offer["confirmed_height"])
        if u_offer.get("op") != "NAME_UPDATE" or h_offer >= h_13:
            return "invalid", None
        offer_tx = chain.get_tx(consent_op["txid"])
        if offer_tx is not None:
            if self._tx_confirmed_height(offer_tx, chain) != h_offer:
                return "invalid", None
            if "version" in offer_tx and offer_tx["version"] != 0x7100:
                return "invalid", None
        if "version" in u_offer and u_offer["version"] != 0x7100:
            return "invalid", None
        consent_out = chain.get_output(consent_op["txid"], consent_op["vout"])
        if not consent_out or consent_out.get("script_pubkey_hex") != b2_spk.hex():
            return "invalid", None
        if sl.compile_script_policy(raw_updates[offer_idx - 1]["owner_policy"])[0] != b2_spk:
            return "invalid", None
        for u_pre in raw_updates[offer_idx:]:
            if int(u_pre["confirmed_height"]) in range(h_offer, h_13):
                if sl.compile_script_policy(u_pre["owner_policy"])[0] != b2_spk:
                    return "invalid", None
        oc_st = self._check_b2_onchain_invariant(
            cand["name"],
            cand["registration"],
            b2_spk.hex(),
            h_13,
            check_until_h,
            origin_id,
            chain,
            allow_origin_at_exact=allow_origin_at_exact,
        )
        if oc_st != "valid":
            return oc_st, None
        return "valid", h_offer

    def _validate_voluntary_rebind_tx(
        self,
        cand: dict[str, Any],
        u13: dict[str, Any],
        u13_idx: int,
        b1_updates: list[dict[str, Any]],
        active_binding: dict[str, Any] | None,
        prev_active_id: str,
        prev_active_seq: int,
        prev_active_name: str,
        origin_id: str,
        nr: dict[str, Any],
        seen_binding_regs: set[tuple[str, str]],
        chain: ChainView,
        h_13: int,
    ) -> tuple[bool, int | None, str | None]:
        """Validate all off-chain §6.1 rules for T_rebind (0x13) and T_offer against current writer-verified eff_pol_1."""
        min_d = max(144, int(nr["delay_blocks"])) if nr["mode"] == "dual_party_delayed" else 144
        max_vol_d = self.binding_profile.voluntary_rebind_max_delay_blocks if self.binding_profile is not None else 35000
        if (
            cand.get("binding_mode") != "voluntary"
            or cand["origin_id"] != origin_id
            or cand["network"] != self.pinned_network
            or cand["genesis"] != self.pinned_genesis
            or cand.get("supersedes_binding_id") != prev_active_id
            or cand["seq"] != prev_active_seq + 1
            or (cand["name"], _outpoint_key(cand["registration"])) in seen_binding_regs
            or len(seen_binding_regs) == 257
            or not (min_d <= cand["delay_blocks"] <= max_vol_d)
        ):
            return False, None, None
        if u13.get("op") != "NAME_UPDATE":
            return False, None, None
        if "version" in u13 and u13["version"] != 0x7100:
            return False, None, None
        try:
            parsed_13 = sl.parse_name_output(bytes.fromhex(u13["output_script_hex"]))
        except (ValueError, KeyError, TypeError):
            return False, None, None
        if parsed_13.get("name") != prev_active_name or parsed_13.get("value") != "{}":
            return False, None, None
        anchor_idx = 0
        if active_binding is not None and active_binding.get("binding_mode") == "voluntary":
            offer_txid_b1 = active_binding.get("consent_outpoint", {}).get("txid")
            found_a: int | None = None
            for idx_a, u_a in enumerate(b1_updates[1:u13_idx], start=1):
                if u_a.get("txid") == offer_txid_b1:
                    found_a = idx_a
                    break
            if found_a is None:
                return False, None, None
            anchor_idx = found_a
        if active_binding is not None and sl.compile_script_policy(b1_updates[anchor_idx]["owner_policy"])[0] != sl.compile_script_policy(active_binding["owner_policy"])[0]:
            return False, None, None
        for i in range(anchor_idx + 1, u13_idx + 1):
            if not self._is_owner_authored_update(b1_updates[i], b1_updates[i - 1]):
                return False, None, None
        eff_pol_1 = b1_updates[u13_idx - 1]["owner_policy"]
        eff_spk_1 = sl.compile_script_policy(eff_pol_1)[0]
        if sl.compile_script_policy(u13["owner_policy"])[0] != eff_spk_1:
            return False, None, None
        tx13 = chain.get_tx(u13["txid"])
        if (
            not tx13
            or self._tx_confirmed_height(tx13, chain) != h_13
            or ("version" in tx13 and tx13["version"] != 0x7100)
            or not self._tx_spends_outpoint(tx13, cand["consent_outpoint"])
            or not self._tx_satisfies_witness_w(tx13, chain)
        ):
            return False, None, None
        b2_st, h_offer = self._validate_b2_invariant(cand, chain, h_13, h_13, origin_id)
        assert b2_st != "incomplete"
        if b2_st != "valid" or h_offer is None:
            return False, None, None
        return True, h_offer, eff_spk_1.hex()

    def _check_b2_step3_activated(
        self,
        binding: dict[str, Any],
        origin_id: str,
        since_h: int,
        until_h: int,
        chain: ChainView,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Verify Step 3 activation on matured voluntary-rebind B_2 (confirmed SIGHASH_ALL OP_NAME_UPDATE at h_act >= since_h writing link.origin == origin_id; invariant from offer_idx onward)."""
        b2_nrec = chain.get_name_for_registration(binding["name"], binding["registration"], historical=True)
        if not self._binding_history_ok_until(b2_nrec, until_h):
            return False, None
        assert b2_nrec is not None
        updates = [u for u in b2_nrec.get("updates", []) if u.get("confirmed_height") is not None and u["confirmed_height"] <= until_h]
        offer_txid = binding.get("consent_outpoint", {}).get("txid")
        offer_idx: int | None = None
        for idx, u in enumerate(updates):
            if u.get("txid") == offer_txid:
                offer_idx = idx
                break
        if offer_idx is None or offer_idx < 1:
            return False, None
        b2_spk = sl.compile_script_policy(binding["owner_policy"])[0]
        if sl.compile_script_policy(updates[offer_idx]["owner_policy"])[0] != b2_spk:
            return False, None
        activated = False
        for idx in range(1, len(updates)):
            u = updates[idx]
            uh = int(u["confirmed_height"])
            if uh >= int(updates[idx - 1]["confirmed_height"]) + self._name_expiry_blocks(chain):
                return False, None
            if not self._is_owner_authored_update(u, updates[idx - 1]):
                return False, None
            if not activated and idx in range(offer_idx + 1, len(updates)):
                if sl.compile_script_policy(u["owner_policy"])[0] != b2_spk:
                    return False, None
                if uh >= since_h:
                    vobj, verr = self._parse_update_value(u, binding["name"])
                    if verr is None and vobj is not None and vobj.get("link", {}).get("origin") == origin_id:
                        activated = True
        if not activated or until_h >= int(updates[-1]["confirmed_height"]) + self._name_expiry_blocks(chain):
            return False, None
        return True, copy.deepcopy(updates[-1]["owner_policy"])

    def _check_b2_step3_activated_onchain(
        self,
        b2_name: str,
        b2_reg: dict[str, Any],
        b2_spk_hex: str,
        origin_id: str,
        since_h: int,
        until_h: int,
        chain: ChainView,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Purely on-chain Step 3 activation check independent of off-chain B_2 JSON (SPEC-04 §6.1, D18-DEC-2)."""
        b2_nrec = chain.get_name_for_registration(b2_name, b2_reg, historical=True)
        if not self._binding_history_ok_until(b2_nrec, until_h):
            return False, None
        assert b2_nrec is not None
        updates = [u for u in b2_nrec.get("updates", []) if u.get("confirmed_height") is not None and int(u["confirmed_height"]) <= until_h]
        if len(updates) < 2:
            return False, None
        activated = False
        for idx in range(1, len(updates)):
            u = updates[idx]
            uh = int(u["confirmed_height"])
            if uh >= int(updates[idx - 1]["confirmed_height"]) + self._name_expiry_blocks(chain):
                return False, None
            if not self._is_owner_authored_update(u, updates[idx - 1]):
                return False, None
            if not activated and uh >= since_h:
                try:
                    u_spk_hex = sl.compile_script_policy(u["owner_policy"])[0].hex()
                except (ValueError, KeyError, TypeError):
                    return False, None
                if u_spk_hex != b2_spk_hex:
                    return False, None
                vobj, verr = self._parse_update_value(u, b2_name)
                if verr is None and vobj is not None and vobj.get("link", {}).get("origin") == origin_id:
                    activated = True
        if not activated or until_h >= int(updates[-1]["confirmed_height"]) + self._name_expiry_blocks(chain):
            return False, None
        return True, copy.deepcopy(updates[-1]["owner_policy"])

    def verify_origin_and_status(
        self,
        origin_bundle: dict[str, Any] | None,
        chain: ChainView,
        *,
        assert_binding_id: str | None = None,
        journal: FencedJournal | None = None,
        at_height: int | None = None,
        at_time: int | None = None,
        historical_existence_only: bool = False,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Walk origin/1, name-binding/1, status_seal, majority, name_recovery spine, roster_seal, and per-slot states."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return None, cb_err
        j_err = self._check_journal(journal)
        if j_err:
            return None, j_err
        if not isinstance(origin_bundle, dict):
            return None, "ORIGIN_UNVERIFIED"
        origin_env = origin_bundle.get("origin")
        if not isinstance(origin_env, (dict, bytes, bytearray)):
            return None, "ORIGIN_UNVERIFIED"
        ok_o, o_res = self._verify_object_wire(origin_env, expected_type="seallink-origin/1")
        if not ok_o:
            return None, o_res
        origin_env = o_res
        op = origin_env["payload"]
        if op["network"] != self.pinned_network or op["genesis"] != self.pinned_genesis:
            return None, "CHAIN_MISMATCH"
        # Fail-closed trusted_origin_issuer_pins (matching (name, registration), D17-H06)
        if not self._is_trusted_origin_issuer(op["issuer"]):
            return None, "ORIGIN_UNVERIFIED"
        card_obj: dict[str, Any] | None = None
        if "card" in origin_bundle:
            raw_card = origin_bundle.get("card")
            ok_card, card_res = self._verify_object_wire(raw_card, expected_type="seallink-card/1") if isinstance(raw_card, (dict, bytes, bytearray)) else (False, None)
            if (
                not ok_card
                or card_res.get("kind") != op["origin_class"]
                or card_res.get("network") != op["network"]
            ):
                return None, "ORIGIN_UNVERIFIED"
            card_obj = card_res
        if "guardian_policy" in op:
            ok_c, code_c = sl.check_guardian_policy_consistency(op["guardian_policy"])
            if not ok_c:
                return None, code_c

        eval_h = chain.tip_height if at_height is None else at_height
        eval_t = chain.now if at_time is None else at_time

        # Verify origin 0x09 anchor & active-chain confirmation depth + Witness Profile W (D17-B14, D18-DEC-4)
        origin_txid = origin_bundle.get("origin_anchor_txid")
        origin_tx = chain.get_tx(origin_txid) if isinstance(origin_txid, str) else None
        dec_o = self._decode_opreturn_tx(origin_tx, chain=chain, expected_action="0x09", expected_commitment=sl.content_addr(origin_env))
        if dec_o is None:
            return None, "ORIGIN_UNVERIFIED"
        h_origin = self._tx_confirmed_height(origin_tx, chain)
        if h_origin is None or h_origin > eval_h:
            return None, "ORIGIN_UNVERIFIED"
        if not self._tx_satisfies_witness_w(origin_tx, chain):
            return None, "CHAIN_TX_CONSTRUCTION"
        if chain.tip_height - h_origin + 1 < self.operator_min_depth:
            return None, "CHAIN_DEPTH_INSUFFICIENT"
        origin_id = sl.object_id(op)

        def _tx_bt(tx_obj: dict[str, Any] | None, h_q: int) -> int | None:
            if isinstance(tx_obj, dict) and tx_obj.get("block_time") is not None and not isinstance(tx_obj["block_time"], bool):
                return int(tx_obj["block_time"])
            bmap = chain.raw.get("block_times", {})
            bt_v = bmap.get(str(h_q))
            if bt_v is None:
                bt_v = bmap.get(h_q)
            return int(bt_v) if (bt_v is not None and not isinstance(bt_v, bool)) else None

        # Check durable origin closure at tip (H-4, G7-06)
        if at_height is None and not historical_existence_only and journal is not None:
            ocl = journal.lookup_closure({"subject_id": origin_id, "subject_kind": "origin"}, legacy_key=origin_id)
            if ocl is not None:
                return None, ocl["cause"]

        # Authoritatively bind origin/1 signature to issuer's link.cred at h_origin + unbroken custody chain + 0x0b h_c cutoff!
        iss_err = self.verify_issuer_role_at_height(
            op["issuer"],
            origin_env,
            "cred",
            h_origin,
            chain,
            journal=journal,
            require_custody_chain=True,
            at_time=_tx_bt(origin_tx, h_origin),
        )
        if iss_err:
            if iss_err in ("CRED_ISSUER_CLOSED", "WIRE_SIGNATURE", "JOURNAL_FENCED", "JOURNAL_LOST"):
                return None, iss_err
            return None, "ORIGIN_UNVERIFIED"

        # D-6 / R2-03 / M-8: Eternal credential with subject.mode="origin" or historical subject.mode="name"
        if historical_existence_only:
            bs_chk = op["binding_seal"]
            bs_chk_spk, _ = sl.compile_script_policy(bs_chk["script_policy"])
            bs_chk_tx = chain.get_tx(bs_chk["txid"])
            bs_chk_h = self._tx_confirmed_height(bs_chk_tx, chain)
            bs_chk_out = chain.get_output(bs_chk["txid"], bs_chk["vout"])
            if (
                bs_chk_h is None
                or bs_chk_h > eval_h
                or not bs_chk_out
                or bs_chk_out.get("script_pubkey_hex") != bs_chk_spk.hex()
                or not self._tx_satisfies_witness_w(bs_chk_tx, chain)
            ):
                return None, "ORIGIN_BINDING_INVALID"
            ss_chk = op["status_seal"]
            ss_chk_spk, _ = sl.compile_script_policy(ss_chk["script_policy"])
            ss_chk_tx = chain.get_tx(ss_chk["txid"])
            ss_chk_h = self._tx_confirmed_height(ss_chk_tx, chain)
            ss_chk_out = chain.get_output(ss_chk["txid"], ss_chk["vout"])
            if (
                ss_chk_h is None
                or ss_chk_h > eval_h
                or not ss_chk_out
                or ss_chk_out.get("script_pubkey_hex") != ss_chk_spk.hex()
                or not self._tx_satisfies_witness_w(ss_chk_tx, chain)
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            if "name_binding" in origin_bundle and origin_bundle["name_binding"] is not None:
                raw_hb = origin_bundle["name_binding"]
                ok_hb, hb = self._verify_object_wire(raw_hb, expected_type="seallink-name-binding/1") if isinstance(raw_hb, (dict, bytes, bytearray)) else (False, None)
                if (
                    not ok_hb
                    or hb.get("origin_id") != origin_id
                    or hb.get("seq") != 1
                    or hb.get("name") != op["claims"]["intended_name"]
                    or sl.compile_script_policy(hb["owner_policy"])[0] != sl.compile_script_policy(op["claims"]["intended_owner_policy"])[0]
                ):
                    return None, "ORIGIN_BINDING_INVALID"
            return {
                "origin_id": origin_id,
                "capacity": "historical",
            }, None

        # Verify initial NameBinding (0x0c) + binding_seal spend + Witness Profile W + self-funded FIRSTUPDATE (D17-B02, Blind Spot #1)
        raw_binding = origin_bundle.get("name_binding")
        bind_txid = origin_bundle.get("name_binding_txid")
        ok_bnd, binding = (
            self._verify_object_wire(raw_binding, expected_type="seallink-name-binding/1")
            if isinstance(raw_binding, (dict, bytes, bytearray))
            else (False, None)
        )
        if (
            not ok_bnd
            or not isinstance(bind_txid, str)
            or not bind_txid
            or binding.get("origin_id") != origin_id
            or binding.get("seq") != 1
        ):
            return None, "ORIGIN_BINDING_INVALID"
        if binding["network"] != self.pinned_network or binding["genesis"] != self.pinned_genesis:
            return None, "CHAIN_MISMATCH"
        int_spk, _ = sl.compile_script_policy(op["claims"]["intended_owner_policy"])
        bnd_spk, _ = sl.compile_script_policy(binding["owner_policy"])
        bs_spk, _ = sl.compile_script_policy(op["binding_seal"]["script_policy"])
        bind_tx = chain.get_tx(bind_txid)
        dec_b = self._decode_opreturn_tx(bind_tx, chain=chain, expected_action="0x0c", expected_commitment=sl.object_id(binding))
        h_bind = self._tx_confirmed_height(bind_tx, chain)
        if (
            binding["name"] != op["claims"]["intended_name"]
            or bnd_spk != int_spk
            or dec_b is None
            or h_bind is None
            or h_bind > eval_h
        ):
            return None, "ORIGIN_BINDING_INVALID"
        if chain.tip_height - h_bind + 1 < self.operator_min_depth:
            return None, "CHAIN_DEPTH_INSUFFICIENT"
        bseal = op["binding_seal"]
        bseal_tx = chain.get_tx(bseal["txid"])
        bseal_h = self._tx_confirmed_height(bseal_tx, chain)
        bseal_out = chain.get_output(bseal["txid"], bseal["vout"])
        spent_match = (
            bool(bseal_out)
            and ((bseal_out.get("spent_by_txid") == bind_txid) or self._tx_spends_outpoint(bind_tx, bseal))
            and not (bseal_out.get("spent_by_txid") and bseal_out["spent_by_txid"] != bind_txid)
            and not (bind_tx.get("inputs") and not self._tx_spends_outpoint(bind_tx, bseal))
        )
        if (
            bseal_h is None
            or not bseal_out
            or bseal_out.get("script_pubkey_hex") != bs_spk.hex()
            or not spent_match
            or not self._tx_satisfies_witness_w(bseal_tx, chain)
            or not self._tx_satisfies_witness_w(bind_tx, chain)
        ):
            return None, "ORIGIN_BINDING_INVALID"
        # D17-B02 / L3-55: Initial 0x0c registration MUST be a confirmed self-funded OP_NAME_FIRSTUPDATE
        # matching binding.owner_policy with h_origin < h_fu <= h_bind and link.origin == origin_id (zero registered_bindings side-channel!)
        b_nrec = chain.get_name_for_registration(binding["name"], binding["registration"], historical=True)
        if b_nrec is None or not isinstance(b_nrec.get("updates"), list) or not b_nrec["updates"]:
            return None, "ORIGIN_BINDING_INVALID"
        fu0 = b_nrec["updates"][0]
        h_fu = fu0.get("confirmed_height")
        try:
            fu0_spk_ok = sl.compile_script_policy(fu0.get("owner_policy"))[0] == bnd_spk
        except (ValueError, KeyError, TypeError):
            fu0_spk_ok = False
        fu_val, fu_err = self._parse_update_value(fu0, binding["name"])
        if (
            fu0.get("op") != "NAME_FIRSTUPDATE"
            or fu0.get("firstupdate_self_funded") is not True
            or not fu0_spk_ok
            or h_fu is None
            or int(h_fu) <= h_origin
            or h_bind < int(h_fu)
            or fu_err is not None
            or not isinstance(fu_val, dict)
            or fu_val.get("link", {}).get("origin") != origin_id
        ):
            return None, "ORIGIN_BINDING_INVALID"

        # Expected institutional authorities (matched by (name, registration) + continuous custody chain, D17-H06)
        exp_cap_auth = op.get("capacity_authority", op["issuer"])
        exp_end_auth = op.get("end_authority", exp_cap_auth)
        allowed_guard_issuers = [op["issuer"]] + ([op["capacity_authority"]] if "capacity_authority" in op else [])

        # Walk status_seal spine FIRST so emancipation trigger & height are known for D-2 non-retroactive 0x10 lockout!
        cur_status_seal = op["status_seal"]
        capacity_confirmed = False
        cap_confirmed_height: int | None = None
        majority_cutoff_reached = False
        emancipated_by_majority = False
        subject_new_owner_policy: dict[str, Any] | None = None
        raw_cap = origin_bundle.get("capacity_record")
        raw_end = origin_bundle.get("end_record")
        ok_cap, cap_rec = (
            self._verify_object_wire(raw_cap, expected_type="seallink-capacity/1")
            if isinstance(raw_cap, (dict, bytes, bytearray))
            else (False, None)
        )
        ok_end, end_rec = (
            self._verify_object_wire(raw_end, expected_type="seallink-end/1")
            if isinstance(raw_end, (dict, bytes, bytearray))
            else (False, None)
        )
        cap_caddr = sl.content_addr(cap_rec) if ok_cap else None
        end_caddr = sl.content_addr(end_rec) if ok_end else None
        seen_status_ops: set[str] = set()
        status_terminal_ok = False
        while True:
            cur_s_key = _outpoint_key(cur_status_seal)
            cur_s_spk, _ = sl.compile_script_policy(cur_status_seal["script_policy"])
            st_tx = chain.get_tx(cur_status_seal["txid"])
            st_tx_h = self._tx_confirmed_height(st_tx, chain)
            sout = chain.get_output(cur_status_seal["txid"], cur_status_seal["vout"])
            if (
                cur_s_key in seen_status_ops
                or len(seen_status_ops) == 257
                or st_tx_h is None
                or st_tx_h > eval_h
                or not sout
                or sout.get("script_pubkey_hex") != cur_s_spk.hex()
                or not self._tx_satisfies_witness_w(st_tx, chain)
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            seen_status_ops.add(cur_s_key)
            spend_txid = sout.get("spent_by_txid")
            if not spend_txid:
                if not sout.get("absent_from_utxo"):
                    status_terminal_ok = True
                break
            stx = chain.get_tx(spend_txid)
            h_spend = self._tx_confirmed_height(stx, chain)
            if stx is not None and h_spend is None:
                if at_height is not None:
                    status_terminal_ok = True
                break
            if at_height is not None and h_spend is not None and h_spend > eval_h:
                status_terminal_ok = True
                break
            dec_s = self._decode_opreturn_tx(stx, chain=chain, expected_action="0x09")
            if (
                dec_s is None
                or h_spend is None
                or (stx.get("inputs") and not self._tx_spends_outpoint(stx, cur_status_seal))
                or not self._tx_satisfies_witness_w(stx, chain)
            ):
                break
            if chain.tip_height - h_spend + 1 < self.operator_min_depth:
                return None, "CHAIN_DEPTH_INSUFFICIENT"
            cur_s_op = {"txid": cur_status_seal["txid"], "vout": cur_status_seal["vout"]}
            if end_caddr is not None and end_caddr == dec_s["commitment"]:
                assert isinstance(end_rec, dict)
                ep = end_rec["payload"]
                if (
                    ep["origin_id"] != origin_id
                    or ep["status_prev_outpoint"] != cur_s_op
                    or not _same_actor_reg(ep["issuer"], exp_end_auth)
                ):
                    break
                if ep["network"] != self.pinned_network or ep["genesis"] != self.pinned_genesis:
                    return None, "CHAIN_MISMATCH"
                e_iss_err = self.verify_issuer_role_at_height(
                    ep["issuer"],
                    end_rec,
                    "cred",
                    h_spend,
                    chain,
                    journal=journal,
                    require_custody_chain=True,
                    at_time=_tx_bt(stx, h_spend),
                )
                if e_iss_err:
                    return None, e_iss_err if e_iss_err in ("CRED_ISSUER_CLOSED", "JOURNAL_FENCED", "JOURNAL_LOST") else "ORIGIN_STATUS_INCOMPLETE"
                if at_height is None and journal is not None:
                    _, jw_err = _record_closure_checked(
                        journal,
                        {"subject_id": origin_id, "subject_kind": "origin"},
                        "SUBJECT_ENDED",
                        observed_at=chain.now,
                        observed_height=chain.tip_height,
                        spend_txid=spend_txid,
                    )
                    if jw_err is not None:
                        return None, jw_err
                return None, "SUBJECT_ENDED"
            if cap_caddr is not None and cap_caddr == dec_s["commitment"]:
                assert isinstance(cap_rec, dict)
                cp = cap_rec["payload"]
                if (
                    cp["origin_id"] != origin_id
                    or cp["status_prev_outpoint"] != cur_s_op
                    or not _same_actor_reg(cp["issuer"], exp_cap_auth)
                ):
                    break
                if cp["network"] != self.pinned_network or cp["genesis"] != self.pinned_genesis:
                    return None, "CHAIN_MISMATCH"
                c_iss_err = self.verify_issuer_role_at_height(
                    cp["issuer"],
                    cap_rec,
                    "cred",
                    h_spend,
                    chain,
                    journal=journal,
                    require_custody_chain=True,
                    at_time=_tx_bt(stx, h_spend),
                )
                if c_iss_err:
                    return None, c_iss_err if c_iss_err in ("CRED_ISSUER_CLOSED", "JOURNAL_FENCED", "JOURNAL_LOST") else "ORIGIN_STATUS_INCOMPLETE"
                nxt_out = chain.get_output(spend_txid, cp["next_status_vout"])
                nxt_spk, _ = sl.compile_script_policy(cp["next_status_policy"])
                if nxt_out and nxt_out.get("script_pubkey_hex") == nxt_spk.hex():
                    capacity_confirmed = True
                    if cap_confirmed_height is None:
                        cap_confirmed_height = h_spend
                    subject_new_owner_policy = cp["subject_new_owner_policy"]
                    cur_status_seal = {"txid": spend_txid, "vout": cp["next_status_vout"], "script_policy": cp["next_status_policy"]}
                    continue
            break
        if not status_terminal_ok:
            return None, "ORIGIN_STATUS_INCOMPLETE"

        # Check majority_commitment (MANDATORY on minor person origins; R2G-03 ORIGIN_UNVERIFIED; R2G-06 mandatory MTP!)
        opened_majority = origin_bundle.get("opened_majority_unix")
        salt_m = origin_bundle.get("majority_salt_hex")
        if "majority_commitment" in op["claims"]:
            if opened_majority is None or isinstance(opened_majority, bool) or not isinstance(opened_majority, int) or not isinstance(salt_m, str):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            try:
                got_mc = sl.clause_commit(salt_m, {"majority_unix": opened_majority})
            except ValueError:
                got_mc = None
            if got_mc != op["claims"]["majority_commitment"]:
                return None, "ORIGIN_UNVERIFIED"
            if at_time is not None:
                if eval_t >= opened_majority:
                    majority_cutoff_reached = True
                    emancipated_by_majority = True
            else:
                interval = chain.raw.get("credible_utc_interval")
                mtp = chain.raw.get("tip_median_time_past")
                if (
                    interval is None
                    or not isinstance(interval, list)
                    or len(interval) != 2
                    or isinstance(interval[0], bool)
                    or isinstance(interval[1], bool)
                    or not isinstance(interval[0], int)
                    or not isinstance(interval[1], int)
                    or interval[0] > interval[1]
                    or mtp is None
                    or isinstance(mtp, bool)
                    or not isinstance(mtp, int)
                    or mtp < 0
                ):
                    return None, "GUARDIAN_TIME_BOUNDARY"
                t_low, t_high = interval[0], interval[1]
                if (t_low < opened_majority <= t_high) or (t_low < opened_majority and mtp >= opened_majority):
                    return None, "GUARDIAN_TIME_BOUNDARY"
                if t_low >= opened_majority:
                    majority_cutoff_reached = True
                    emancipated_by_majority = True

        # Unified 5-subphase (1 -> 2 -> 3 -> 4 -> 4b) height-ordered binding state machine
        # (SPEC-04 §6, self-describing 80B 0x13 #2 / D17-B01, D17-B02/B03, D17-H05, L5-M08, L3-34/53)
        active_binding: dict[str, Any] | None = binding
        active_id: str = sl.object_id(binding)
        active_seq: int = 1
        active_name: str = binding["name"]
        active_reg: dict[str, Any] = copy.deepcopy(binding["registration"])
        active_binding_invalid = False
        seen_binding_regs: set[tuple[str, str]] = {(binding["name"], _outpoint_key(binding["registration"]))}
        active_recovery_seal: dict[str, Any] | None = None
        last_recovery_promo_height: int | None = None
        last_recovery_promo_time: int | None = None
        pre_trigger_pks: set[str] = set(self._extract_policy_pubkeys(op["claims"]["intended_owner_policy"]))
        for bu in b_nrec.get("updates", []):
            bh_u = bu.get("confirmed_height")
            if bh_u is None:
                continue
            before_cap = cap_confirmed_height is None or bh_u < cap_confirmed_height
            bu_bt = bu.get("block_time")
            before_maj = opened_majority is None or bu_bt is None or int(bu_bt) < opened_majority
            if before_cap and before_maj:
                pre_trigger_pks.update(self._extract_policy_pubkeys(bu.get("owner_policy")))
        recovery_events: list[dict[str, Any]] = []
        voluntary_rebind_events: list[dict[str, Any]] = []
        recovery_burned = False
        nr = op["name_recovery"]
        raw_rec_cands = origin_bundle.get("recovery_bindings", [])
        raw_reb_cands = origin_bundle.get("voluntary_rebind_bindings", [])
        if not isinstance(raw_rec_cands, list) or not isinstance(raw_reb_cands, list):
            return None, "ORIGIN_STATUS_INCOMPLETE"
        rec_candidates_list: list[Any] = list(raw_rec_cands) + list(raw_reb_cands)
        if origin_bundle.get("pending_recovery_binding") is not None:
            rec_candidates_list.append(origin_bundle["pending_recovery_binding"])
        rec_by_id: dict[str, dict[str, Any]] = {}
        invalid_rec_preimages: set[str] = set()
        for rb in rec_candidates_list:
            if not isinstance(rb, (dict, bytes, bytearray)):
                continue
            ok_rb, rb_res = self._verify_object_wire(rb, expected_type="seallink-name-binding/1")
            if ok_rb:
                rec_by_id[sl.object_id(rb_res)] = rb_res
            else:
                try:
                    rb_raw = rb if isinstance(rb, dict) else json.loads(bytes(rb).decode("utf-8"))
                    if isinstance(rb_raw, dict):
                        ok_parsed, _ = self._verify_object_wire(rb_raw, expected_type="seallink-name-binding/1")
                        if not ok_parsed:
                            invalid_rec_preimages.add(sl.object_id(rb_raw))
                except Exception:
                    pass

        if nr["mode"] == "none":
            if any(rb.get("binding_mode") != "voluntary" for rb in rec_by_id.values()):
                return None, "RECOVERY_FORBIDDEN"
            exp_rec_spk: bytes | None = None
        else:
            active_recovery_seal = nr["recovery_seal"]
            exp_rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(nr["disposer_pk"], nr["arbiter_pk"])}
            exp_rec_spk = sl.compile_script_policy(exp_rec_pol)[0]

        seen_rec_ops: set[str] = set()
        is_autonomous: bool = "guardian_policy" not in op
        h_emancipated: int | None = h_origin if is_autonomous else None
        emancipated_owner_policy: dict[str, Any] | None = None
        awaiting_activation = False
        awaiting_activation_since: int | None = None
        awaiting_activation_b2_spk_hex: str | None = None
        pending_rec: dict[str, Any] | None = None
        pending_reb: dict[str, Any] | None = None
        processed_13_txids: set[str] = set()

        def _find_name_for_reg(reg_op: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
            """Resolve on-chain (name, nrec) deterministically from a registration outpoint (txid, vout)."""
            for nm, rec_n in chain.raw.get("names", {}).items():
                if isinstance(rec_n, dict) and rec_n.get("registration") == reg_op:
                    return nm, rec_n
            for nm, recs_l in chain.raw.get("name_registrations", {}).items():
                if isinstance(recs_l, list):
                    for rec_n in recs_l:
                        if isinstance(rec_n, dict) and rec_n.get("registration") == reg_op:
                            return nm, rec_n
            return None, None

        def _block_time_at(h_q: int, fallback_tx: dict[str, Any] | None = None, zero_delay: bool = False) -> int | None:
            blk_times = chain.raw.get("block_times", {})
            bt = blk_times.get(str(h_q))
            if bt is None:
                bt = blk_times.get(h_q)
            if bt is None and fallback_tx is not None and fallback_tx.get("deadline_block_time") is not None:
                bt = fallback_tx["deadline_block_time"]
            if bt is None and fallback_tx is not None and fallback_tx.get("block_time") is not None and zero_delay:
                bt = fallback_tx["block_time"]
            return int(bt) if (bt is not None and not isinstance(bt, bool)) else None

        def _inspect_active_rec_seal() -> tuple[int | None, str | None, dict[str, Any] | None, str | None]:
            if active_recovery_seal is None or recovery_burned or exp_rec_spk is None:
                return None, None, None, None
            cur_r_key = _outpoint_key(active_recovery_seal)
            r_tx_cre = chain.get_tx(active_recovery_seal["txid"])
            r_cre_h = self._tx_confirmed_height(r_tx_cre, chain)
            rout = chain.get_output(active_recovery_seal["txid"], active_recovery_seal["vout"])
            if (
                cur_r_key in seen_rec_ops
                or len(seen_rec_ops) == 257
                or r_cre_h is None
                or r_cre_h > eval_h
                or not rout
                or rout.get("script_pubkey_hex") != exp_rec_spk.hex()
                or not self._tx_satisfies_witness_w(r_tx_cre, chain)
            ):
                return None, None, None, "ORIGIN_STATUS_INCOMPLETE"
            rspend = rout.get("spent_by_txid")
            if not rspend:
                if rout.get("absent_from_utxo"):
                    return None, None, None, "ORIGIN_STATUS_INCOMPLETE"
                return None, None, None, None
            rtx = chain.get_tx(rspend)
            rtx_h = self._tx_confirmed_height(rtx, chain)
            if rtx is None or rtx_h is None:
                if at_height is not None:
                    return None, None, None, None
                return None, None, None, "ORIGIN_STATUS_INCOMPLETE"
            if at_height is not None and rtx_h > eval_h:
                return None, None, None, None
            return rtx_h, rspend, rtx, None

        def _try_open_0x0c(rspend: str, rtx: dict[str, Any], h_r: int) -> tuple[dict[str, Any] | None, str | None]:
            nonlocal active_recovery_seal, recovery_burned
            assert active_recovery_seal is not None and exp_rec_spk is not None
            seen_rec_ops.add(_outpoint_key(active_recovery_seal))
            dec_r = self._decode_opreturn_tx(rtx, chain=chain, expected_action="0x0c")
            has_cont_out = any(
                isinstance(ov, dict) and ov.get("script_pubkey_hex") == exp_rec_spk.hex()
                for ov in (rtx.get("outputs") or {}).values()
            )
            if (
                dec_r is None
                or (rtx.get("inputs") and not self._tx_spends_outpoint(rtx, active_recovery_seal))
                or not self._tx_satisfies_witness_w(rtx, chain)
                or not has_cont_out
            ):
                recovery_burned = True
                active_recovery_seal = None
                recovery_events.append({"outcome": "recovery_burned", "spend_txid": rspend})
                return None, None
            cand_id = dec_r["commitment"]
            cand = rec_by_id.get(cand_id)
            if cand is None:
                if cand_id in invalid_rec_preimages:
                    recovery_burned = True
                    active_recovery_seal = None
                    recovery_events.append({"outcome": "recovery_burned", "spend_txid": rspend})
                    return None, None
                # D17-B03 (L3-04): Unknown 0x0c preimage MUST have a unique matching both_of_2 continuation output; else fail closed ORIGIN_STATUS_INCOMPLETE!
                cont_vouts = [
                    int(vk)
                    for vk, ov in (rtx.get("outputs") or {}).items()
                    if isinstance(ov, dict) and ov.get("script_pubkey_hex") == exp_rec_spk.hex()
                ]
                if len(cont_vouts) != 1:
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                next_unk_seal = {"txid": rspend, "vout": cont_vouts[0], "script_policy": active_recovery_seal["script_policy"]}
                active_recovery_seal = next_unk_seal
                return {
                    "cand": None,
                    "cand_id": cand_id,
                    "deadline": h_r + nr["delay_blocks"],
                    "h_start": h_r,
                    "next_rec_seal": next_unk_seal,
                    "rtx": rtx,
                    "unknown_preimage": True,
                }, None
            sup_id = cand.get("supersedes_binding_id")
            sup_ok = sup_id == active_id and cand["seq"] == active_seq + 1
            bad_cand = (
                cand.get("binding_mode") != "recovery"
                or cand["origin_id"] != origin_id
                or cand["network"] != self.pinned_network
                or cand["genesis"] != self.pinned_genesis
                or not sup_ok
                or (cand["name"], _outpoint_key(cand["registration"])) in seen_binding_regs
                or sl.compile_script_policy(cand["next_recovery_policy"])[0] != exp_rec_spk
            )
            if bad_cand:
                recovery_burned = True
                active_recovery_seal = None
                recovery_events.append({"outcome": "recovery_burned", "spend_txid": rspend})
                return None, None
            # D17-B02 / D17-H05: Recovery registration history must be untruncated through h_r;
            # updates[0] MUST be a confirmed self-funded OP_NAME_FIRSTUPDATE matching cand.owner_policy & link.origin == origin_id!
            cand_nrec_0c = chain.get_name_for_registration(cand["name"], cand["registration"], historical=True)
            if (
                not isinstance(cand_nrec_0c, dict)
                or not self._binding_history_ok_until(cand_nrec_0c, h_r)
                or not isinstance(cand_nrec_0c.get("updates"), list)
                or not cand_nrec_0c["updates"]
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            cfu0 = cand_nrec_0c["updates"][0]
            cfu_h = cfu0.get("confirmed_height")
            cfu_val, cfu_err = self._parse_update_value(cfu0, cand["name"])
            try:
                cfu_spk_ok = sl.compile_script_policy(cfu0.get("owner_policy"))[0] == sl.compile_script_policy(cand["owner_policy"])[0]
            except (ValueError, KeyError, TypeError):
                cfu_spk_ok = False
            if (
                cfu0.get("op") != "NAME_FIRSTUPDATE"
                or cfu0.get("firstupdate_self_funded") is not True
                or cfu_h is None
                or int(cfu_h) > h_r
                or not cfu_spk_ok
                or cfu_err is not None
                or not isinstance(cfu_val, dict)
                or cfu_val.get("link", {}).get("origin") != origin_id
            ):
                recovery_burned = True
                active_recovery_seal = None
                recovery_events.append({"outcome": "recovery_burned", "spend_txid": rspend})
                return None, None
            next_seal_out = chain.get_output(rspend, cand["next_recovery_vout"])
            if not next_seal_out or next_seal_out.get("script_pubkey_hex") != exp_rec_spk.hex():
                recovery_burned = True
                active_recovery_seal = None
                recovery_events.append({"outcome": "recovery_burned", "spend_txid": rspend})
                return None, None
            next_rec_seal = {
                "txid": rspend,
                "vout": cand["next_recovery_vout"],
                "script_policy": cand["next_recovery_policy"],
            }
            active_recovery_seal = next_rec_seal
            return {
                "cand": cand,
                "cand_id": cand_id,
                "deadline": h_r + nr["delay_blocks"],
                "h_start": h_r,
                "next_rec_seal": next_rec_seal,
                "rtx": rtx,
            }, None

        def _check_0x10_at_h(
            bnd_name: str,
            bnd_reg: dict[str, Any],
            cand_id: str,
            h_q: int,
            *,
            check_state3_lockout: bool,
            exp_prev_spk_hex: str | None = None,
            bnd_obj: dict[str, Any] | None = None,
        ) -> str:
            nrec_c = chain.get_name_for_registration(bnd_name, bnd_reg, historical=True)
            if not self._binding_history_ok_until(nrec_c, h_q):
                return "NONE"
            assert nrec_c is not None
            upds_c = nrec_c.get("updates", [])
            # L3-53: Determine binding anchor update and require unbroken owner-authored chain of custody up to u_idx!
            anchor_idx_c = 0
            if isinstance(bnd_obj, dict) and bnd_obj.get("binding_mode") == "voluntary":
                offer_tid_c = bnd_obj.get("consent_outpoint", {}).get("txid")
                for idx_ac, u_ac in enumerate(upds_c[1:], start=1):
                    if u_ac.get("txid") == offer_tid_c:
                        anchor_idx_c = idx_ac
                        break
            for u_idx in range(anchor_idx_c + 1, len(upds_c)):
                u_c = upds_c[u_idx]
                if u_c.get("confirmed_height") != h_q:
                    continue
                auth_chain_ok = True
                for k_c in range(anchor_idx_c + 1, u_idx + 1):
                    st_kc = self._owner_authorship_status(upds_c[k_c], upds_c[k_c - 1])
                    if st_kc == "unavailable":
                        return "INCOMPLETE"
                    if st_kc != "yes":
                        auth_chain_ok = False
                        break
                if not auth_chain_ok:
                    continue
                if exp_prev_spk_hex is not None:
                    try:
                        if sl.compile_script_policy(upds_c[u_idx - 1]["owner_policy"])[0].hex() != exp_prev_spk_hex:
                            continue
                    except (ValueError, KeyError, TypeError):
                        continue
                slnk_c, bad_c = self._extract_slnk_bytes_strict(u_c)
                if bad_c or slnk_c is None:
                    continue
                try:
                    dec_c = sl.decode_opreturn_with_criticality(slnk_c)
                except ValueError:
                    continue
                if dec_c.get("advisory") or dec_c.get("critical_scope") or dec_c["action"] != "0x10" or dec_c["commitment"] != cand_id:
                    continue
                # L5-M08 (HIGH-11): Enforce State-3 cancel lockout even when h_cancel == h_emancipated (same block)!
                if check_state3_lockout and "guardian_policy" in op and (not is_autonomous or (h_emancipated is not None and h_q <= h_emancipated)):
                    locked_by_cap = cap_confirmed_height is not None and h_q >= cap_confirmed_height
                    cancel_bt = u_c.get("block_time")
                    locked_by_maj = (opened_majority is not None) and (cancel_bt is None or int(cancel_bt) >= opened_majority)
                    if locked_by_cap or locked_by_maj:
                        already_s4, _ = self._check_emancipation_handover(
                            bnd_name,
                            bnd_reg,
                            op["claims"]["intended_owner_policy"],
                            subject_new_owner_policy,
                            chain,
                            active_binding=bnd_obj,
                            at_height=h_q - 1,
                            cap_confirmed_height=cap_confirmed_height,
                            last_recovery_promo_height=last_recovery_promo_height,
                            last_recovery_promo_time=last_recovery_promo_time,
                            majority_cutoff_reached=locked_by_maj,
                            opened_majority=opened_majority,
                            pre_trigger_pks=pre_trigger_pks,
                        )
                        if not already_s4:
                            continue
                return "CANCEL"
            return "NONE"

        def _promote_pending_rec(prec: dict[str, Any], h_promo: int) -> str | None:
            nonlocal active_binding, active_id, active_seq, active_name, active_reg, active_binding_invalid
            nonlocal last_recovery_promo_height, last_recovery_promo_time
            nonlocal awaiting_activation, awaiting_activation_since, awaiting_activation_b2_spk_hex, is_autonomous, h_emancipated, emancipated_owner_policy
            if prec.get("unknown_preimage") or prec.get("cand") is None:
                return "ORIGIN_STATUS_INCOMPLETE"
            cand = prec["cand"]
            cand_id = prec["cand_id"]
            prev_id = active_id
            promo_bt_int = _block_time_at(h_promo, prec["rtx"], zero_delay=(nr["delay_blocks"] == 0))
            promoted_before_cap = cap_confirmed_height is None or h_promo < cap_confirmed_height
            promoted_before_maj = opened_majority is None or promo_bt_int is None or promo_bt_int < opened_majority
            if promoted_before_cap and promoted_before_maj:
                pre_trigger_pks.update(self._extract_policy_pubkeys(cand.get("owner_policy")))
                cand_nrec_pt = chain.get_name_for_registration(cand["name"], cand["registration"], historical=True)
                if isinstance(cand_nrec_pt, dict):
                    for cu in cand_nrec_pt.get("updates", []):
                        cuh = cu.get("confirmed_height")
                        if cuh is None:
                            continue
                        c_before_cap = cap_confirmed_height is None or int(cuh) < cap_confirmed_height
                        cu_bt = cu.get("block_time")
                        c_before_maj = opened_majority is None or cu_bt is None or int(cu_bt) < opened_majority
                        if c_before_cap and c_before_maj:
                            pre_trigger_pks.update(self._extract_policy_pubkeys(cu.get("owner_policy")))
            last_recovery_promo_height = h_promo
            last_recovery_promo_time = promo_bt_int
            recovery_events.append({
                "candidate_id": cand_id,
                "next_recovery_seal": prec["next_rec_seal"],
                "outcome": "promoted",
                "superseded_id": prev_id,
            })
            if assert_binding_id is not None and assert_binding_id == prev_id:
                return "ORIGIN_BINDING_INVALID"
            active_binding = cand
            active_id = cand_id
            active_seq = int(cand["seq"])
            active_name = cand["name"]
            active_reg = copy.deepcopy(cand["registration"])
            active_binding_invalid = False
            seen_binding_regs.add((cand["name"], _outpoint_key(cand["registration"])))
            awaiting_activation = False
            awaiting_activation_since = None
            awaiting_activation_b2_spk_hex = None
            emancipated_owner_policy = None
            if not is_autonomous and "guardian_policy" in op:
                maj_reached_here = (opened_majority is not None and promo_bt_int is not None and promo_bt_int >= opened_majority) or (
                    majority_cutoff_reached and h_promo == eval_h
                )
                cap_reached_here = cap_confirmed_height is not None and h_promo >= cap_confirmed_height
                if cap_reached_here or maj_reached_here:
                    hok, hpol = self._check_emancipation_handover(
                        active_name,
                        active_reg,
                        op["claims"]["intended_owner_policy"],
                        subject_new_owner_policy,
                        chain,
                        active_binding=active_binding,
                        at_height=h_promo,
                        cap_confirmed_height=cap_confirmed_height,
                        last_recovery_promo_height=last_recovery_promo_height,
                        last_recovery_promo_time=last_recovery_promo_time,
                        majority_cutoff_reached=maj_reached_here,
                        opened_majority=opened_majority,
                        pre_trigger_pks=pre_trigger_pks,
                    )
                    if hok and hpol is not None:
                        is_autonomous = True
                        h_emancipated = h_promo
                        emancipated_owner_policy = hpol
            return None

        # Pre-index owner-authored 0x13 (full decoded frame) and 0x10 events per (name, reg) once (O(n))
        events_13_cache: dict[tuple[str, str], tuple[list[tuple[int, int, dict[str, Any], dict[str, Any], list[dict[str, Any]]]], list[int], list[int]]] = {}
        events_10_cache: dict[tuple[str, str], dict[str, list[int]]] = {}

        def _get_indexed_events(bnd_name: str, bnd_reg: dict[str, Any]) -> tuple[list[tuple[int, int, dict[str, Any], dict[str, Any], list[dict[str, Any]]]], dict[str, list[int]], list[int], list[int]]:
            ckey = (bnd_name, _outpoint_key(bnd_reg))
            if ckey in events_13_cache:
                evs, bad_hs, inc_hs = events_13_cache[ckey]
                return evs, events_10_cache.get(ckey, {}), bad_hs, inc_hs
            nrec_b = chain.get_name_for_registration(bnd_name, bnd_reg, historical=True)
            if not isinstance(nrec_b, dict):
                events_13_cache[ckey] = ([], [], [])
                events_10_cache[ckey] = {}
                return [], {}, [], []
            raw_u = nrec_b.get("updates", [])
            feh_b = nrec_b.get("first_error_height") if nrec_b.get("history_truncated", False) else None
            upds_b = [
                u for u in raw_u
                if u.get("confirmed_height") is not None
                and int(u["confirmed_height"]) <= eval_h
                and (feh_b is None or int(u["confirmed_height"]) < int(feh_b))
            ]
            out_13: list[tuple[int, int, dict[str, Any], dict[str, Any], list[dict[str, Any]]]] = []
            out_10: dict[str, list[int]] = {}
            bad_hs: list[int] = []
            inc_hs: list[int] = []
            for idx in range(1, len(upds_b)):
                u = upds_b[idx]
                uh = int(u["confirmed_height"])
                auth_ev = self._owner_authorship_status(u, upds_b[idx - 1])
                if auth_ev == "unavailable":
                    inc_hs.append(uh)
                    continue
                if auth_ev != "yes":
                    continue
                slnk_b, bad_b = self._extract_slnk_bytes_strict(u)
                if not bad_b and slnk_b is None:
                    continue
                if bad_b or slnk_b is None:
                    bad_hs.append(uh)
                    continue
                try:
                    dec_b = sl.decode_opreturn_with_criticality(slnk_b)
                except ValueError:
                    bad_hs.append(uh)
                    continue
                if dec_b.get("critical_scope") == "forward_only":
                    try:
                        same_own_ev = (
                            sl.compile_script_policy(u["owner_policy"])[0]
                            == sl.compile_script_policy(upds_b[idx - 1]["owner_policy"])[0]
                        )
                    except (ValueError, KeyError, TypeError):
                        same_own_ev = False
                    if same_own_ev:
                        inc_hs.append(uh)
                    continue
                act_b = dec_b.get("action")
                if act_b == "0x13":
                    out_13.append((uh, idx, dec_b, u, upds_b))
                elif act_b == "0x10":
                    out_10.setdefault(dec_b["commitment"], []).append(uh)
            events_13_cache[ckey] = (out_13, bad_hs, inc_hs)
            events_10_cache[ckey] = out_10
            return out_13, out_10, bad_hs, inc_hs

        def _collect_0x13_events(bnd_name: str, bnd_reg: dict[str, Any], min_h: int) -> list[tuple[int, int, dict[str, Any], dict[str, Any], list[dict[str, Any]]]]:
            evs_all, _, _, _ = _get_indexed_events(bnd_name, bnd_reg)
            return [e for e in evs_all if e[0] >= min_h and e[3].get("txid") not in processed_13_txids]

        def _validate_0x13_onchain(
            dec_13: dict[str, Any],
            u13: dict[str, Any],
            idx13: int,
            upds13: list[dict[str, Any]],
            h_13: int,
        ) -> tuple[dict[str, Any] | None, bool]:
            """Purely on-chain 80B 0x13 validation (100% independent of off-chain B_2 JSON! #2 / D17-B01).
            Returns (onchain_ctx_or_None, history_incomplete).
            """
            min_d = max(144, int(nr["delay_blocks"])) if nr["mode"] == "dual_party_delayed" else 144
            max_vol_d = self.binding_profile.voluntary_rebind_max_delay_blocks if self.binding_profile is not None else 35000
            delay_13 = int(dec_13["delay_blocks"])
            if not (min_d <= delay_13 <= max_vol_d) or len(seen_binding_regs) >= min(257, max(2, self.max_automaton_steps)):
                return None, False
            b2_reg = {"txid": dec_13["b2_reg_txid"], "vout": int(dec_13["b2_reg_vout"])}
            b2_name, b2_nrec = _find_name_for_reg(b2_reg)
            if b2_name is None or b2_nrec is None:
                return None, False
            if (b2_name, _outpoint_key(b2_reg)) in seen_binding_regs:
                return None, False
            if not self._binding_history_ok_until(b2_nrec, h_13):
                return None, True
            b2_upds = [u for u in b2_nrec.get("updates", []) if u.get("confirmed_height") is not None and int(u["confirmed_height"]) <= h_13]
            if not b2_upds:
                return None, False
            b2_fu = b2_upds[0]
            if b2_fu.get("op") != "NAME_FIRSTUPDATE" or b2_fu.get("confirmed_height") is None or int(b2_fu["confirmed_height"]) > h_13:
                return None, False
            try:
                b2_spk_13 = sl.compile_script_policy(b2_upds[-1]["owner_policy"])[0].hex()
            except (ValueError, KeyError, TypeError):
                return None, False
            if u13.get("op") != "NAME_UPDATE" or ("version" in u13 and u13["version"] != 0x7100):
                return None, False
            try:
                parsed_13 = sl.parse_name_output(bytes.fromhex(u13["output_script_hex"]))
            except (ValueError, KeyError, TypeError):
                return None, False
            if parsed_13.get("name") != active_name or parsed_13.get("value") != "{}":
                return None, False
            try:
                eff_spk_1 = sl.compile_script_policy(upds13[idx13 - 1]["owner_policy"])[0]
                u13_spk = sl.compile_script_policy(u13["owner_policy"])[0]
            except (ValueError, KeyError, TypeError):
                return None, False
            if u13_spk != eff_spk_1:
                return None, False
            tx13 = chain.get_tx(u13["txid"])
            if (
                not tx13
                or self._tx_confirmed_height(tx13, chain) != h_13
                or ("version" in tx13 and tx13["version"] != 0x7100)
                or not self._tx_satisfies_witness_w(tx13, chain)
            ):
                return None, False
            # D18-DEC-2(3): Require on-chain T_offer consent spend (tx13 MUST spend >= 1 input matching confirmed b2_reg owner script at h_13)!
            has_b2_consent_spend = False
            for inp13 in tx13.get("inputs", []):
                if not isinstance(inp13, dict):
                    continue
                pspk13: str | None = None
                if (
                    isinstance(inp13.get("prev_txid"), str)
                    and isinstance(inp13.get("prev_vout"), int)
                    and not isinstance(inp13.get("prev_vout"), bool)
                ):
                    pout13 = chain.get_output(inp13["prev_txid"], inp13["prev_vout"])
                    if isinstance(pout13, dict) and isinstance(pout13.get("script_pubkey_hex"), str):
                        pspk13 = pout13["script_pubkey_hex"]
                if pspk13 is None and isinstance(inp13.get("prevout_script_pubkey_hex"), str):
                    pspk13 = inp13["prevout_script_pubkey_hex"]
                if pspk13 == b2_spk_13:
                    has_b2_consent_spend = True
                    break
            if not has_b2_consent_spend:
                return None, False
            # On-chain check that b2_reg is healthy at h_13 (un-expired, no premature link.origin)
            oc_b2_st = self._check_b2_onchain_invariant(b2_name, b2_reg, b2_spk_13, h_13, h_13, origin_id, chain)
            if oc_b2_st == "incomplete":
                return None, True
            if oc_b2_st != "valid":
                return None, False
            return {
                "b2_name": b2_name,
                "b2_reg": b2_reg,
                "b2_spk_hex": b2_spk_13,
                "delay_blocks": delay_13,
                "eff_spk_1_hex": eff_spk_1.hex(),
            }, False

        def _apply_0x10_cancel_rec(h_q: int) -> tuple[bool, str | None]:
            nonlocal pending_rec
            assert pending_rec is not None
            c_res = _check_0x10_at_h(
                active_name, active_reg, pending_rec["cand_id"], h_q, check_state3_lockout=True, bnd_obj=active_binding
            )
            if c_res == "INCOMPLETE":
                return False, "ORIGIN_STATUS_INCOMPLETE"
            if c_res == "CANCEL":
                recovery_events.append({
                    "candidate_id": pending_rec["cand_id"],
                    "next_recovery_seal": pending_rec["next_rec_seal"],
                    "outcome": "cancelled_restored",
                })
                if assert_binding_id is not None and assert_binding_id == pending_rec["cand_id"]:
                    return False, "RECOVERY_FORBIDDEN"
                pending_rec = None
                return True, None
            return False, None

        def _apply_0x10_cancel_reb(h_q: int) -> tuple[bool, str | None]:
            nonlocal pending_reb
            assert pending_reb is not None
            c_b1 = _check_0x10_at_h(
                active_name, active_reg, pending_reb["cand_id"], h_q, check_state3_lockout=False,
                exp_prev_spk_hex=pending_reb["eff_spk_1_hex"], bnd_obj=active_binding,
            )
            c_b2 = _check_0x10_at_h(
                pending_reb["b2_name"], pending_reb["b2_reg"], pending_reb["cand_id"], h_q, check_state3_lockout=False,
                exp_prev_spk_hex=pending_reb["b2_spk_hex"],
            )
            if c_b1 == "INCOMPLETE" or c_b2 == "INCOMPLETE":
                return False, "ORIGIN_STATUS_INCOMPLETE"
            if c_b1 == "CANCEL" or c_b2 == "CANCEL":
                voluntary_rebind_events.append({
                    "candidate_id": pending_reb["cand_id"],
                    "outcome": "cancelled_restored",
                })
                if assert_binding_id is not None and assert_binding_id == pending_reb["cand_id"]:
                    return False, "RECOVERY_FORBIDDEN"
                pending_reb = None
                return True, None
            return False, None

        cur_h = h_bind
        automaton_completed = False
        state_steps_used = 0
        max_total_iters = self.max_automaton_steps * 8
        for _iter in range(max_total_iters):
            # D17-B03 (L3-03): Inspect active_recovery_seal UNCONDITIONALLY (never blind while pending_rec is open!)
            rec_spend_h, rec_spend_txid, rec_spend_tx, r_err = _inspect_active_rec_seal()
            if r_err is not None:
                return None, r_err
            if rec_spend_h is not None and rec_spend_h < cur_h:
                return None, "ORIGIN_STATUS_INCOMPLETE"

            h_cands: set[int] = set()

            def _add_cand(h_val: int | None, *, lo: int = cur_h, hi: int = eval_h) -> None:
                if h_val is not None and int(h_val) in range(lo, hi + 1):
                    h_cands.add(int(h_val))

            # M-1 / F-09: NEVER schedule routine ward renewals — only cap_confirmed_height, policy-change heights, or post-trigger heights!
            if not is_autonomous and "guardian_policy" in op:
                _add_cand(cap_confirmed_height)
                act_nrec_em = chain.get_name_for_registration(active_name, active_reg, historical=True)
                if isinstance(act_nrec_em, dict):
                    u_list_em = act_nrec_em.get("updates", [])
                    prev_em_spk: bytes | None = None
                    for u_em in u_list_em:
                        try:
                            cur_em_spk = sl.compile_script_policy(u_em.get("owner_policy"))[0]
                        except (ValueError, KeyError, TypeError):
                            cur_em_spk = None
                        uh_em = u_em.get("confirmed_height")
                        bt_em = u_em.get("block_time")
                        is_policy_chg = prev_em_spk is not None and cur_em_spk != prev_em_spk
                        is_post_cap = cap_confirmed_height is not None and uh_em is not None and int(uh_em) in range(cap_confirmed_height + 1, eval_h + 1)
                        is_post_maj = opened_majority is not None and bt_em is not None and int(bt_em) >= opened_majority
                        if is_policy_chg or is_post_cap or is_post_maj:
                            _add_cand(uh_em)
                        prev_em_spk = cur_em_spk
            if awaiting_activation and awaiting_activation_since is not None:
                act_nrec_s3 = chain.get_name_for_registration(active_name, active_reg, historical=True)
                if isinstance(act_nrec_s3, dict):
                    lo_s3 = max(cur_h, awaiting_activation_since)
                    for u_s3 in act_nrec_s3.get("updates", []):
                        uh_s3 = u_s3.get("confirmed_height")
                        if uh_s3 is not None and int(uh_s3) in range(lo_s3, eval_h + 1):
                            v_s3, e_s3 = self._parse_update_value(u_s3, active_name)
                            if e_s3 is None and v_s3 is not None and v_s3.get("link", {}).get("origin") == origin_id:
                                _add_cand(uh_s3, lo=lo_s3)
                                break
            if pending_rec is not None:
                win_end = min(pending_rec["deadline"] - 1, eval_h)
                nrec_pr = chain.get_name_for_registration(active_name, active_reg, historical=True)
                if not self._binding_history_ok_until(nrec_pr, win_end):
                    # D17-H05 (L3-06): If State-3 cancel lockout already voids ALL 0x10s from max(feh, h_start)..win_end, do NOT brick recovery!
                    state3_locked_tail = False
                    if "guardian_policy" in op and not is_autonomous and isinstance(nrec_pr, dict):
                        feh_pr = nrec_pr.get("first_error_height")
                        eff_start_lock = max(int(feh_pr), int(pending_rec["h_start"])) if isinstance(feh_pr, int) and not isinstance(feh_pr, bool) else int(pending_rec["h_start"])
                        lock_cap = cap_confirmed_height is not None and cap_confirmed_height <= eff_start_lock
                        bt_lock = _block_time_at(eff_start_lock)
                        lock_maj = opened_majority is not None and (bt_lock is not None and bt_lock >= opened_majority)
                        if lock_cap or lock_maj:
                            already_s4_pr, _ = self._check_emancipation_handover(
                                active_name, active_reg, op["claims"]["intended_owner_policy"], subject_new_owner_policy,
                                chain, active_binding=active_binding, at_height=eff_start_lock - 1,
                                cap_confirmed_height=cap_confirmed_height, last_recovery_promo_height=last_recovery_promo_height,
                                last_recovery_promo_time=last_recovery_promo_time, majority_cutoff_reached=lock_maj,
                                opened_majority=opened_majority, pre_trigger_pks=pre_trigger_pks,
                            )
                            if not already_s4_pr:
                                state3_locked_tail = True
                    if not state3_locked_tail:
                        return None, "ORIGIN_STATUS_INCOMPLETE"
                _, evs10_pr, _, inc_pr = _get_indexed_events(active_name, active_reg)
                if any(ih <= win_end for ih in inc_pr):
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                for uh_10 in evs10_pr.get(pending_rec["cand_id"], ()):
                    _add_cand(uh_10, hi=win_end)
                _add_cand(pending_rec["deadline"])
            if pending_reb is not None:
                win_end_r = min(pending_reb["deadline"] - 1, eval_h)
                for bn_chk, br_chk in ((active_name, active_reg), (pending_reb["b2_name"], pending_reb["b2_reg"])):
                    nrec_rb = chain.get_name_for_registration(bn_chk, br_chk, historical=True)
                    if not self._binding_history_ok_until(nrec_rb, win_end_r):
                        return None, "ORIGIN_STATUS_INCOMPLETE"
                    _, evs10_rb, _, inc_rb = _get_indexed_events(bn_chk, br_chk)
                    if any(ih <= win_end_r for ih in inc_rb):
                        return None, "ORIGIN_STATUS_INCOMPLETE"
                    for uh_10 in evs10_rb.get(pending_reb["cand_id"], ()):
                        _add_cand(uh_10, hi=win_end_r)
                _add_cand(pending_reb["deadline"])
            _add_cand(rec_spend_h)
            evs_13 = _collect_0x13_events(active_name, active_reg, cur_h)
            for uh_13, _idx13, _dec13, _u13, _upds13 in evs_13:
                h_cands.add(uh_13)

            # D18-M02 / D18-H06: Fail closed ORIGIN_STATUS_INCOMPLETE on forward_only (0x15..0x1f) or unavailable authorship on active binding!
            _, _, _, cur_inc_hs = _get_indexed_events(active_name, active_reg)
            next_h_bound = min(h_cands) if h_cands else eval_h
            if any(cur_h <= ih <= next_h_bound for ih in cur_inc_hs):
                return None, "ORIGIN_STATUS_INCOMPLETE"

            # Decouple termination from step budget: empty h_cands completes without consuming a step (M01)
            if not h_cands:
                automaton_completed = True
                break
            H = min(h_cands)
            step_changed_state = False

            # ---- Phase 1: Status, Emancipation (incl. H_self > H_promo for B_rec), & Step 3 activation ----
            if not is_autonomous and "guardian_policy" in op:
                bt_h = _block_time_at(H)
                cap_at_h = cap_confirmed_height is not None and H >= cap_confirmed_height
                maj_at_h = (opened_majority is not None and bt_h is not None and bt_h >= opened_majority) or (
                    majority_cutoff_reached and H == eval_h
                )
                if cap_at_h or maj_at_h:
                    hok, hpol = self._check_emancipation_handover(
                        active_name,
                        active_reg,
                        op["claims"]["intended_owner_policy"],
                        subject_new_owner_policy,
                        chain,
                        active_binding=active_binding,
                        at_height=H,
                        cap_confirmed_height=cap_confirmed_height,
                        last_recovery_promo_height=last_recovery_promo_height,
                        last_recovery_promo_time=last_recovery_promo_time,
                        majority_cutoff_reached=maj_at_h,
                        opened_majority=opened_majority,
                        pre_trigger_pks=pre_trigger_pks,
                    )
                    if hok and hpol is not None:
                        is_autonomous = True
                        h_emancipated = H
                        emancipated_owner_policy = hpol
                        step_changed_state = True
            if awaiting_activation and awaiting_activation_since is not None:
                if active_binding is not None:
                    s3_ok, s3_pol = self._check_b2_step3_activated(active_binding, origin_id, awaiting_activation_since, H, chain)
                elif awaiting_activation_b2_spk_hex is not None:
                    s3_ok, s3_pol = self._check_b2_step3_activated_onchain(
                        active_name, active_reg, awaiting_activation_b2_spk_hex, origin_id, awaiting_activation_since, H, chain
                    )
                else:
                    s3_ok, s3_pol = False, None
                if s3_ok and s3_pol is not None:
                    awaiting_activation = False
                    awaiting_activation_since = None
                    awaiting_activation_b2_spk_hex = None
                    emancipated_owner_policy = s3_pol
                    step_changed_state = True

            # ---- Phase 2: Maturity of pending transitions (deadline == H) ----
            if pending_rec is not None and pending_rec["deadline"] == H:
                perr = _promote_pending_rec(pending_rec, H)
                if perr is not None:
                    return None, perr
                pending_rec = None
                step_changed_state = True
                rec_spend_h, rec_spend_txid, rec_spend_tx, r_err2 = _inspect_active_rec_seal()
                if r_err2 is not None:
                    return None, r_err2
            if pending_reb is not None and pending_reb["deadline"] == H:
                step_changed_state = True
                # D18-DEC-2: Purely on-chain B_2 invariant determines abort vs unconditional on-chain promotion!
                b2_oc_st = self._check_b2_onchain_invariant(
                    pending_reb["b2_name"],
                    pending_reb["b2_reg"],
                    pending_reb["b2_spk_hex"],
                    pending_reb["h_start"],
                    H,
                    origin_id,
                    chain,
                    allow_origin_at_exact=origin_id,
                )
                if b2_oc_st == "incomplete":
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                if b2_oc_st != "valid":
                    voluntary_rebind_events.append({
                        "candidate_id": pending_reb["cand_id"],
                        "outcome": "aborted_b2_invalid",
                    })
                    pending_reb = None
                else:
                    prev_id_rb = active_id
                    prev_seq_rb = active_seq
                    prev_name_rb = active_name
                    prev_binding_rb = active_binding
                    cand_id_rb = pending_reb["cand_id"]
                    b2_name_rb = pending_reb["b2_name"]
                    b2_reg_rb = pending_reb["b2_reg"]
                    # Unconditionally advance on-chain state (ALWAYS awaiting_activation = True; zero off-chain split-brain!)
                    active_id = cand_id_rb
                    active_seq = prev_seq_rb + 1
                    active_name = b2_name_rb
                    active_reg = copy.deepcopy(b2_reg_rb)
                    seen_binding_regs.add((active_name, _outpoint_key(active_reg)))
                    awaiting_activation = True
                    awaiting_activation_since = H
                    awaiting_activation_b2_spk_hex = pending_reb["b2_spk_hex"]
                    voluntary_rebind_events.append({
                        "candidate_id": cand_id_rb,
                        "outcome": "promoted",
                        "superseded_id": prev_id_rb,
                    })
                    if assert_binding_id is not None and assert_binding_id == prev_id_rb:
                        return None, "ORIGIN_BINDING_INVALID"
                    cand_off = rec_by_id.get(cand_id_rb)
                    if cand_off is None:
                        active_binding = None
                        active_binding_invalid = cand_id_rb in invalid_rec_preimages
                    else:
                        # Validate off-chain B_2 JSON strictly against on-chain 0x13 parameters + T_offer + B_2 invariant
                        off_match = (
                            cand_off["name"] == b2_name_rb
                            and cand_off["registration"] == b2_reg_rb
                            and cand_off["delay_blocks"] == pending_reb["delay_blocks"]
                        )
                        if off_match:
                            seen_before_b2 = seen_binding_regs - {(active_name, _outpoint_key(active_reg))}
                            ok_tx13, _, _ = self._validate_voluntary_rebind_tx(
                                cand_off,
                                pending_reb["u13"],
                                pending_reb["idx13"],
                                pending_reb["upds13"],
                                prev_binding_rb,
                                prev_id_rb,
                                prev_seq_rb,
                                prev_name_rb,
                                origin_id,
                                nr,
                                seen_before_b2,
                                chain,
                                pending_reb["h_start"],
                            )
                            if ok_tx13:
                                b2_full_st, _ = self._validate_b2_invariant(
                                    cand_off, chain, pending_reb["h_start"], H, origin_id, allow_origin_at_exact=origin_id
                                )
                                assert b2_full_st != "incomplete"
                                off_match = (b2_full_st == "valid")
                            else:
                                off_match = False
                        if off_match:
                            active_binding = cand_off
                            active_binding_invalid = False
                        else:
                            # Stay on-chain at (cand_id, seq+1, b2_reg) with active_binding_invalid=True (NEVER revert to B_1!)
                            active_binding = None
                            active_binding_invalid = True
                    pending_reb = None

            # ---- Phase 2b: Same-height Step-3 activation at exact maturity H == awaiting_activation_since (D18-DEC-2) ----
            if awaiting_activation and awaiting_activation_since == H:
                if active_binding is not None:
                    s3_now, s3_now_pol = self._check_b2_step3_activated(active_binding, origin_id, H, H, chain)
                elif awaiting_activation_b2_spk_hex is not None:
                    s3_now, s3_now_pol = self._check_b2_step3_activated_onchain(
                        active_name, active_reg, awaiting_activation_b2_spk_hex, origin_id, H, H, chain
                    )
                else:
                    s3_now, s3_now_pol = False, None
                if s3_now and s3_now_pol is not None:
                    awaiting_activation = False
                    awaiting_activation_since = None
                    awaiting_activation_b2_spk_hex = None
                    emancipated_owner_policy = s3_now_pol
                    step_changed_state = True

            # ---- Phase 3: Cancellations (0x10) & 0x0c intercepts of previously opened transitions (H < deadline) ----
            opened_rec_at_h = False
            opened_reb_at_h = False
            if pending_rec is not None:
                cancelled_r, cerr_r = _apply_0x10_cancel_rec(H)
                if cerr_r is not None:
                    return None, cerr_r
                if cancelled_r:
                    step_changed_state = True
                    rec_spend_h, rec_spend_txid, rec_spend_tx, r_err3 = _inspect_active_rec_seal()
                    if r_err3 is not None:
                        return None, r_err3
            if pending_reb is not None:
                if rec_spend_h == H and rec_spend_txid is not None and rec_spend_tx is not None and not recovery_burned:
                    new_prec, o_err = _try_open_0x0c(rec_spend_txid, rec_spend_tx, H)
                    if o_err is not None:
                        return None, o_err
                    rec_spend_h = None
                    step_changed_state = True
                    if new_prec is not None:
                        voluntary_rebind_events.append({
                            "candidate_id": pending_reb["cand_id"],
                            "outcome": "intercepted_by_0x0c",
                        })
                        pending_reb = None
                        pending_rec = new_prec
                        opened_rec_at_h = True
                if pending_reb is not None:
                    cancelled_rb, cerr_rb = _apply_0x10_cancel_reb(H)
                    if cerr_rb is not None:
                        return None, cerr_rb
                    if cancelled_rb:
                        step_changed_state = True

            # ---- Phase 4: New proposals (0x0c STRICTLY BEFORE 0x13) ----
            started_0x0c_at_h = opened_rec_at_h
            if (
                pending_rec is not None
                and rec_spend_h == H
                and rec_spend_txid is not None
                and not recovery_burned
            ):
                # D17-B03 (L3-03): Spending continuation active_recovery_seal while another 0x0c is STILL pending burns recovery!
                seen_rec_ops.add(_outpoint_key(active_recovery_seal))
                recovery_burned = True
                active_recovery_seal = None
                recovery_events.append({"outcome": "recovery_burned", "spend_txid": rec_spend_txid})
                rec_spend_h = None
                step_changed_state = True
            elif (
                pending_rec is None
                and pending_reb is None
                and rec_spend_h == H
                and rec_spend_txid is not None
                and rec_spend_tx is not None
                and not recovery_burned
            ):
                new_prec4, o_err4 = _try_open_0x0c(rec_spend_txid, rec_spend_tx, H)
                if o_err4 is not None:
                    return None, o_err4
                rec_spend_h = None
                step_changed_state = True
                if new_prec4 is not None:
                    pending_rec = new_prec4
                    opened_rec_at_h = True
                    started_0x0c_at_h = True

            evs_13_h = _collect_0x13_events(active_name, active_reg, H)
            for uh_13, idx13, dec13, u13, upds13 in evs_13_h:
                if uh_13 != H:
                    continue
                cid13 = dec13["commitment"]
                processed_13_txids.add(u13["txid"])
                precond_ok = (
                    not started_0x0c_at_h
                    and pending_rec is None
                    and pending_reb is None
                    and is_autonomous
                    and not awaiting_activation
                    and not active_binding_invalid
                )
                if not precond_ok:
                    voluntary_rebind_events.append({"candidate_id": cid13, "outcome": "rejected", "txid": u13["txid"]})
                    continue
                # #2 / D17-B01: Purely on-chain 80B 0x13 validity gate (identical across ALL verifiers with or without off-chain B_2 JSON!)
                oc13, oc13_inc = _validate_0x13_onchain(dec13, u13, idx13, upds13, H)
                if oc13_inc:
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                if oc13 is None:
                    voluntary_rebind_events.append({"candidate_id": cid13, "outcome": "rejected", "txid": u13["txid"]})
                    continue
                pending_reb = {
                    "b2_name": oc13["b2_name"],
                    "b2_reg": oc13["b2_reg"],
                    "b2_spk_hex": oc13["b2_spk_hex"],
                    "cand_id": cid13,
                    "deadline": H + oc13["delay_blocks"],
                    "delay_blocks": oc13["delay_blocks"],
                    "eff_spk_1_hex": oc13["eff_spk_1_hex"],
                    "h_start": H,
                    "idx13": idx13,
                    "txid": u13["txid"],
                    "u13": u13,
                    "upds13": upds13,
                }
                opened_reb_at_h = True
                step_changed_state = True

            # ---- Phase 4b: Same-block 0x10 on newly opened transitions at H (inclusive [h_start, deadline)) ----
            if opened_rec_at_h and pending_rec is not None:
                if pending_rec["deadline"] == H:
                    perr_0 = _promote_pending_rec(pending_rec, H)
                    if perr_0 is not None:
                        return None, perr_0
                    pending_rec = None
                else:
                    _, cerr_4b_r = _apply_0x10_cancel_rec(H)
                    if cerr_4b_r is not None:
                        return None, cerr_4b_r
            if opened_reb_at_h and pending_reb is not None:
                _, cerr_4b_rb = _apply_0x10_cancel_reb(H)
                if cerr_4b_rb is not None:
                    return None, cerr_4b_rb

            # M-1: Budget applies strictly to state-changing transitions (rejected/junk frames never brick recovery!)
            if step_changed_state:
                state_steps_used += 1
                if state_steps_used > self.max_automaton_steps:
                    return None, "ORIGIN_STATUS_INCOMPLETE"

            # Re-check if active_recovery_seal advanced to a new seal also spent at H; otherwise strictly advance H + 1
            if active_recovery_seal is not None and not recovery_burned:
                next_rh, _, _, next_rerr = _inspect_active_rec_seal()
                if next_rerr is not None:
                    return None, next_rerr
                if next_rh == H:
                    cur_h = H
                    continue
            cur_h = H + 1

        if not automaton_completed:
            return None, "ORIGIN_STATUS_INCOMPLETE"
        if pending_rec is not None:
            return None, "ORIGIN_STATUS_INCOMPLETE" if pending_rec.get("unknown_preimage") else "RECOVERY_FORBIDDEN"
        if pending_reb is not None:
            return None, "RECOVERY_FORBIDDEN"
        if active_binding is None:
            return None, "ORIGIN_BINDING_INVALID" if active_binding_invalid else "ORIGIN_STATUS_INCOMPLETE"
        # D14-B09 / D18-M02 / D18-H06: Check FINAL active_binding for malformed SLNK frames or incomplete/forward_only frames <= eval_h
        _, _, active_bad_hs, active_inc_hs = _get_indexed_events(active_name, active_reg)
        if active_bad_hs:
            return None, "CHAIN_FRAME_INVALID"
        if active_inc_hs:
            return None, "ORIGIN_STATUS_INCOMPLETE"
        final_active_nrec = chain.get_name_for_registration(active_name, active_reg, historical=True)
        if final_active_nrec is not None and not self._binding_history_ok_until(final_active_nrec, eval_h):
            return None, "ORIGIN_STATUS_INCOMPLETE"
        voluntary_latest_pol: dict[str, Any] | None = None
        if awaiting_activation or active_binding.get("binding_mode") == "voluntary":
            s3_fin_ok, voluntary_latest_pol = self._check_b2_step3_activated(active_binding, origin_id, 0, eval_h, chain)
            if awaiting_activation or not s3_fin_ok or voluntary_latest_pol is None:
                return None, "ORIGIN_BINDING_INVALID"
        if recovery_burned and assert_binding_id is not None and assert_binding_id != active_id:
            return None, "RECOVERY_FORBIDDEN"

        # G-9: Verify presented card matches active_binding name
        if card_obj is not None and card_obj.get("name") != active_binding["name"]:
            return None, "ORIGIN_UNVERIFIED"

        # Decision 1B / H-5 / M-9: Unified emancipation state machine for BOTH person & agent (R2G-02, R2G-04)
        emancipation_triggered = capacity_confirmed or majority_cutoff_reached
        if emancipation_triggered:
            if active_binding.get("binding_mode") == "voluntary":
                emancipated_owner_policy = voluntary_latest_pol
            else:
                handover_ok, latest_em_pol = self._check_emancipation_handover(
                    active_binding["name"],
                    active_binding["registration"],
                    op["claims"]["intended_owner_policy"],
                    subject_new_owner_policy,
                    chain,
                    active_binding=active_binding,
                    at_height=at_height,
                    cap_confirmed_height=cap_confirmed_height,
                    last_recovery_promo_height=last_recovery_promo_height,
                    last_recovery_promo_time=last_recovery_promo_time,
                    majority_cutoff_reached=majority_cutoff_reached,
                    opened_majority=opened_majority,
                    pre_trigger_pks=pre_trigger_pks,
                )
                if not handover_ok or latest_em_pol is None:
                    return None, "GUARDIAN_TRANSFER_PENDING"
                emancipated_owner_policy = latest_em_pol
            eff_binding = copy.deepcopy(active_binding)
            if emancipated_owner_policy is not None:
                eff_binding["owner_policy"] = copy.deepcopy(emancipated_owner_policy)
            return {
                "origin_id": origin_id,
                "capacity": "autonomous",
                "binding": active_binding,
                "effective_binding": eff_binding,
                "active_recovery_seal": active_recovery_seal,
                "recovery_burned": recovery_burned,
                "recovery_events": recovery_events,
                "voluntary_rebind_events": voluntary_rebind_events,
                "emancipated_by_majority": emancipated_by_majority,
            }, None

        if "guardian_policy" not in op:
            if active_binding.get("binding_mode") == "voluntary":
                emancipated_owner_policy = voluntary_latest_pol
            elif isinstance(final_active_nrec, dict):
                nrec_eff, nerr_eff = self.resolve_name(
                    active_binding["name"],
                    chain,
                    expected_registration=active_binding["registration"],
                    require_writer=True,
                    require_history=True,
                    at_height=at_height,
                    historical=(at_height is not None),
                    allow_unresolved_voluntary_rebind=True,
                )
                if nerr_eff is None and nrec_eff is not None:
                    emancipated_owner_policy = copy.deepcopy(nrec_eff["owner_policy"])
            eff_b = copy.deepcopy(active_binding)
            if emancipated_owner_policy is not None:
                eff_b["owner_policy"] = copy.deepcopy(emancipated_owner_policy)
            return {
                "origin_id": origin_id,
                "capacity": "autonomous",
                "binding": active_binding,
                "effective_binding": eff_b,
                "active_recovery_seal": active_recovery_seal,
                "recovery_burned": recovery_burned,
                "recovery_events": recovery_events,
                "voluntary_rebind_events": voluntary_rebind_events,
            }, None

        # Walk roster_seal chain & per-slot UTXO chains at eval_h (R1 #1, G-5, R2G-08, H-4, Decision 4)
        gp = op["guardian_policy"]
        active_roster: dict[str, Any] = {
            "revision": gp["revision"],
            "revision_size": gp["revision_size"],
            "disposer_pk": gp["disposer_pk"],
            "arbiter_pk": gp["arbiter_pk"],
            "challenger_pk": gp["challenger_pk"],
            "quorums": gp["quorums"],
            "appointment_delay_blocks": gp["appointment_delay_blocks"],
        }
        cur_roster_seal = gp["roster_seal"]
        raw_roster_recs = origin_bundle.get("roster_records", [])
        raw_guard_recs = origin_bundle.get("guardian_records", [])
        raw_init_disc = origin_bundle.get("initial_guardian_disclosures", {})
        raw_guard_assents = origin_bundle.get("guardian_assents", [])
        if (
            not isinstance(raw_roster_recs, list)
            or not isinstance(raw_guard_recs, list)
            or not isinstance(raw_init_disc, dict)
            or not isinstance(raw_guard_assents, list)
        ):
            return None, "ORIGIN_STATUS_INCOMPLETE"
        roster_records_by_caddr: dict[str, dict[str, Any]] = {}
        for r in raw_roster_recs:
            if isinstance(r, dict):
                try:
                    roster_records_by_caddr[sl.content_addr(r)] = r
                except Exception:
                    pass
        slot_states: dict[int, dict[str, Any]] = {}
        init_vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(gp["disposer_pk"], gp["arbiter_pk"])}
        for s in gp["slots"]:
            slot_states[s["slot"]] = {
                "state": "initial_vacant",
                "vacant_outpoint": {"txid": s["vacant_utxo"]["txid"], "vout": s["vacant_utxo"]["vout"]},
                "vacant_policy": s["vacant_utxo"].get("script_policy", init_vac_pol),
                "initial_guardian_commitment": s["initial_guardian_commitment"],
            }

        g_by_caddr: dict[str, dict[str, Any]] = {}
        g_by_id: dict[str, dict[str, Any]] = {}
        for g in raw_guard_recs:
            if isinstance(g, dict) and isinstance(g.get("payload"), dict):
                try:
                    g_by_caddr[sl.content_addr(g)] = g
                    g_by_id[sl.object_id(g["payload"])] = g
                except Exception:
                    pass
        init_disclosures = raw_init_disc
        g_assents_by_target: dict[str, dict[str, Any]] = {}
        for ga in raw_guard_assents:
            if isinstance(ga, dict) and isinstance(ga.get("payload"), dict) and isinstance(ga["payload"].get("target_id"), str):
                g_assents_by_target[ga["payload"]["target_id"]] = ga

        def _is_allowed_guard_issuer(iss_pin: dict[str, Any]) -> bool:
            return any(_same_actor_reg(iss_pin, allow) for allow in allowed_guard_issuers)

        def trace_slot(
            slot_num: int,
            st: dict[str, Any],
            roster_ctx: dict[str, Any],
            *,
            max_h: int | None = None,
        ) -> dict[str, Any]:
            limit_h = eval_h if max_h is None else max_h
            is_hist_cutoff = (at_height is not None) or (max_h is not None)
            cur = copy.deepcopy(st)
            exp_vac_spk, _ = sl.compile_script_policy(
                {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(roster_ctx["disposer_pk"], roster_ctx["arbiter_pk"])}
            )
            for _ in range(257):
                if cur["state"] in ("initial_vacant", "vacant"):
                    op_u = cur["vacant_outpoint"]
                    u_tx = chain.get_tx(op_u["txid"])
                    u_tx_h = self._tx_confirmed_height(u_tx, chain)
                    uout = chain.get_output(op_u["txid"], op_u["vout"])
                    if (
                        u_tx_h is None
                        or u_tx_h > limit_h
                        or not uout
                        or uout.get("script_pubkey_hex") != exp_vac_spk.hex()
                        or not self._tx_satisfies_witness_w(u_tx, chain)
                    ):
                        cur["state"] = "contested_burned"
                        return cur
                    if not uout.get("spent_by_txid"):
                        if uout.get("absent_from_utxo"):
                            cur["state"] = "contested_burned"
                        return cur
                    stxid = uout["spent_by_txid"]
                    stx = chain.get_tx(stxid)
                    if not stx:
                        cur["state"] = "contested_burned"
                        return cur
                    h_stx = self._tx_confirmed_height(stx, chain)
                    if h_stx is None or h_stx > limit_h:
                        return cur
                    dec = self._decode_opreturn_tx(stx, chain=chain, require_confirmed=True)
                    if dec is None:
                        cur["state"] = "contested_burned"
                        return cur
                    if (stx.get("inputs") and not self._tx_spends_outpoint(stx, op_u)) or not self._tx_satisfies_witness_w(stx, chain):
                        cur["state"] = "contested_burned"
                        return cur
                    if chain.tip_height - h_stx + 1 < self.operator_min_depth:
                        return cur
                    stx_bt = stx.get("block_time")
                    ref_t_stx = int(stx_bt) if (stx_bt is not None and not isinstance(stx_bt, bool)) else _block_time_at(h_stx)

                    # Direct initial activation (0x12) ONLY from initial_vacant at revision 1
                    if dec["action"] == "0x12":
                        if cur["state"] != "initial_vacant" or roster_ctx["revision"] != 1:
                            cur["state"] = "contested_burned"
                            return cur
                        grec = g_by_caddr.get(dec["commitment"])
                        if not grec:
                            cur["state"] = "contested_burned"
                            return cur
                        ok_gw, gw_res = self._verify_object_wire(grec, expected_type="seallink-guardian/1")
                        if not ok_gw or gw_res["payload"].get("activation_mode") != "initial":
                            cur["state"] = "contested_burned"
                            return cur
                        grec = gw_res
                        gp_rec = grec["payload"]
                        if (
                            gp_rec["origin_id"] != origin_id
                            or gp_rec["slot"] != slot_num
                            or gp_rec["revision"] != 1
                            or gp_rec["network"] != self.pinned_network
                            or gp_rec["genesis"] != self.pinned_genesis
                            or gp_rec["prev_outpoint"] != {"txid": op_u["txid"], "vout": op_u["vout"]}
                            or not _is_allowed_guard_issuer(gp_rec["issuer"])
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        if self.verify_issuer_role_at_height(
                            gp_rec["issuer"], grec, "cred", h_stx, chain, journal=journal, require_custody_chain=True, at_time=ref_t_stx
                        ) is not None:
                            cur["state"] = "contested_burned"
                            return cur
                        if not self._verify_guardian_incoming_assent(
                            grec, g_assents_by_target, chain, at_height=h_stx,
                            journal=journal, origin_bundles_by_oid=origin_bundles_by_oid, ref_time=ref_t_stx,
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        disc = init_disclosures.get(str(slot_num)) or init_disclosures.get(slot_num)
                        try:
                            disc_ok = (
                                isinstance(disc, dict)
                                and isinstance(disc.get("salt_hex"), str)
                                and sl.clause_commit(disc["salt_hex"], gp_rec["guardian"]) == cur["initial_guardian_commitment"]
                            )
                        except ValueError:
                            disc_ok = False
                        if not disc_ok:
                            cur["state"] = "contested_burned"
                            return cur
                        ap_pol = gp_rec["active_policy"]
                        if ap_pol.get("template") != "either_of_2" or (
                            ap_pol["keys"]["a"] != roster_ctx["disposer_pk"] and ap_pol["keys"]["b"] != roster_ctx["disposer_pk"]
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        act_op = {"txid": stxid, "vout": gp_rec["active_vout"]}
                        aout = chain.get_output(act_op["txid"], act_op["vout"])
                        exp_act_spk, _ = sl.compile_script_policy(ap_pol)
                        if not aout or aout.get("script_pubkey_hex") != exp_act_spk.hex():
                            cur["state"] = "contested_burned"
                            return cur
                        cur = {
                            "state": "active",
                            "active_outpoint": act_op,
                            "active_policy": ap_pol,
                            "guardian_name": gp_rec["guardian"]["name"],
                            "guardian_pin": gp_rec["guardian"],
                            "guardian_id": sl.object_id(gp_rec),
                            "term": gp_rec["term"],
                        }
                        continue

                    # Stage 1 appointment (0x0d)
                    if dec["action"] == "0x0d":
                        # B-15: forbid 0x0d on new_vacant before roster revision effective_delay_blocks elapsed!
                        if cur.get("min_appoint_height") is not None and h_stx < cur["min_appoint_height"]:
                            cur["state"] = "contested_burned"
                            return cur
                        grec = g_by_caddr.get(dec["commitment"])
                        if not grec:
                            cur["state"] = "contested_burned"
                            return cur
                        ok_gw, gw_res = self._verify_object_wire(grec, expected_type="seallink-guardian/1")
                        if not ok_gw or gw_res["payload"].get("activation_mode") != "appointed":
                            cur["state"] = "contested_burned"
                            return cur
                        grec = gw_res
                        gp_rec = grec["payload"]
                        if (
                            gp_rec["origin_id"] != origin_id
                            or gp_rec["slot"] != slot_num
                            or gp_rec["revision"] != roster_ctx["revision"]
                            or gp_rec["network"] != self.pinned_network
                            or gp_rec["genesis"] != self.pinned_genesis
                            or gp_rec["prev_outpoint"] != {"txid": op_u["txid"], "vout": op_u["vout"]}
                            or not _is_allowed_guard_issuer(gp_rec["issuer"])
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        if self.verify_issuer_role_at_height(
                            gp_rec["issuer"], grec, "cred", h_stx, chain, journal=journal, require_custody_chain=True, at_time=ref_t_stx
                        ) is not None:
                            cur["state"] = "contested_burned"
                            return cur
                        if not self._verify_guardian_incoming_assent(
                            grec, g_assents_by_target, chain, at_height=h_stx,
                            journal=journal, origin_bundles_by_oid=origin_bundles_by_oid, ref_time=ref_t_stx,
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        pp = gp_rec["pending_policy"]
                        ap_pol = gp_rec["active_policy"]
                        try:
                            exp_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(pp["keys"]["guardian"], roster_ctx["disposer_pk"])}
                            exp_act_spk_chk, _ = sl.compile_script_policy(exp_act_pol)
                            got_act_spk_chk, _ = sl.compile_script_policy(ap_pol)
                        except (ValueError, KeyError, TypeError):
                            exp_act_spk_chk, got_act_spk_chk = b"", b"x"
                        if (
                            pp.get("template") != "guardian_slot_pending"
                            or pp["keys"]["disposer"] != roster_ctx["disposer_pk"]
                            or pp["keys"]["challenger"] != roster_ctx["challenger_pk"]
                            or pp["delay_blocks"] != gp_rec["effective_delay_blocks"]
                            or gp_rec["effective_delay_blocks"] < roster_ctx["appointment_delay_blocks"]
                            or ap_pol.get("template") != "either_of_2"
                            or got_act_spk_chk != exp_act_spk_chk
                        ):
                            cur["state"] = "contested_burned"
                            return cur
                        pend_op = {"txid": stxid, "vout": gp_rec["pending_vout"]}
                        pout = chain.get_output(pend_op["txid"], pend_op["vout"])
                        exp_pend_spk, _ = sl.compile_script_policy(pp)
                        if not pout or pout.get("script_pubkey_hex") != exp_pend_spk.hex():
                            cur["state"] = "contested_burned"
                            return cur
                        cur = {
                            "state": "pending_delay",
                            "pending_outpoint": pend_op,
                            "pending_policy": pp,
                            "pending_height": h_stx,
                            "delay_blocks": gp_rec["effective_delay_blocks"],
                            "guardian_record": grec,
                        }
                        continue
                    cur["state"] = "contested_burned"
                    return cur
                elif cur["state"] == "pending_delay":
                    pop = cur["pending_outpoint"]
                    pout = chain.get_output(pop["txid"], pop["vout"])
                    if not pout:
                        cur["state"] = "contested_burned"
                        return cur
                    if not pout.get("spent_by_txid"):
                        if pout.get("absent_from_utxo"):
                            cur["state"] = "contested_burned"
                        return cur
                    stxid = pout["spent_by_txid"]
                    stx = chain.get_tx(stxid)
                    h_stx_p = self._tx_confirmed_height(stx, chain)
                    if not stx or h_stx_p is None or h_stx_p > limit_h:
                        return cur
                    dec = self._decode_opreturn_tx(stx, chain=chain, require_confirmed=True)
                    grec = cur["guardian_record"]
                    gp_rec = grec["payload"]
                    gid = sl.object_id(gp_rec)
                    if dec is not None and dec.get("action") == "0x0e" and dec.get("commitment") == gid:
                        if h_stx_p < cur["pending_height"] + cur["delay_blocks"]:
                            cur["state"] = "contested_burned"
                            return cur
                        if chain.tip_height - h_stx_p + 1 < self.operator_min_depth:
                            return cur
                        if not self._is_0x0e_guardian_csv_branch(
                            stx, pop, cur["pending_policy"], cur["delay_blocks"]
                        ) or not self._tx_satisfies_witness_w(stx, chain):
                            cur["state"] = "contested_burned"
                            return cur
                        act_op = {"txid": stxid, "vout": 0}
                        aout = chain.get_output(stxid, 0)
                        exp_act_spk, _ = sl.compile_script_policy(gp_rec["active_policy"])
                        if not aout or aout.get("script_pubkey_hex") != exp_act_spk.hex():
                            cur["state"] = "contested_burned"
                            return cur
                        cur = {
                            "state": "active",
                            "active_outpoint": act_op,
                            "active_policy": gp_rec["active_policy"],
                            "guardian_name": gp_rec["guardian"]["name"],
                            "guardian_pin": gp_rec["guardian"],
                            "guardian_id": gid,
                            "term": gp_rec["term"],
                        }
                        continue
                    vout0 = chain.get_output(stxid, 0)
                    if vout0 and vout0.get("script_pubkey_hex") == exp_vac_spk.hex():
                        # L3-37: Enforce operator_min_depth on pending_delay -> vacant transition!
                        if chain.tip_height - h_stx_p + 1 < self.operator_min_depth:
                            return cur
                        cur = {"state": "vacant", "vacant_outpoint": {"txid": stxid, "vout": 0}}
                        continue
                    cur["state"] = "contested_burned"
                    return cur
                elif cur["state"] == "active":
                    aop = cur["active_outpoint"]
                    if not is_hist_cutoff and journal is not None:
                        scl = journal.lookup_closure(
                            {"origin_id": origin_id, "outpoint": aop, "slot": slot_num, "subject_kind": "guardian_slot"}
                        )
                        if scl is not None:
                            cur["state"] = "contested_burned"
                            return cur
                    aout = chain.get_output(aop["txid"], aop["vout"])
                    if not aout:
                        cur["state"] = "contested_burned"
                        return cur
                    if not aout.get("spent_by_txid"):
                        if aout.get("absent_from_utxo"):
                            cur["state"] = "contested_burned"
                        return cur
                    stxid = aout["spent_by_txid"]
                    stx = chain.get_tx(stxid)
                    h_stx_a = self._tx_confirmed_height(stx, chain)
                    if is_hist_cutoff and stx is not None and (h_stx_a is None or h_stx_a > limit_h):
                        return cur
                    vout0 = chain.get_output(stxid, 0)
                    # D18-B07: Lawful active -> vacant spend (vout[0] == exp_vac_spk) at 0 <= depth < operator_min_depth
                    # transitions immediately to non-signing halt_pending (ZERO SEAL_SPENT closure, cannot sign, not burned)!
                    if stx and vout0 and vout0.get("script_pubkey_hex") == exp_vac_spk.hex():
                        if h_stx_a is None or (chain.tip_height - h_stx_a + 1) < self.operator_min_depth:
                            cur = {
                                "state": "halt_pending",
                                "pending_vacant_outpoint": {"txid": stxid, "vout": 0},
                                "prev_active_outpoint": aop,
                            }
                            return cur
                        cur = {"state": "vacant", "vacant_outpoint": {"txid": stxid, "vout": 0}}
                        continue
                    if not is_hist_cutoff and journal is not None:
                        _, jw_err = _record_closure_checked(
                            journal,
                            {"origin_id": origin_id, "outpoint": aop, "slot": slot_num, "subject_kind": "guardian_slot"},
                            "SEAL_SPENT",
                            observed_at=chain.now,
                            observed_height=chain.tip_height,
                            spend_txid=stxid,
                        )
                        if jw_err is not None:
                            return {"state": "_journal_err", "err": jw_err}
                    cur["state"] = "contested_burned"
                    return cur
                else:
                    return cur
            return {"state": "_walk_exhausted"}

        seen_roster_ops: set[str] = set()
        while True:
            cur_rk = _outpoint_key(cur_roster_seal)
            exp_r_spk, _ = sl.compile_script_policy(
                {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(active_roster["disposer_pk"], active_roster["arbiter_pk"])}
            )
            r_cre_tx = chain.get_tx(cur_roster_seal["txid"])
            r_cre_h_ro = self._tx_confirmed_height(r_cre_tx, chain)
            rout = chain.get_output(cur_roster_seal["txid"], cur_roster_seal["vout"])
            if (
                cur_rk in seen_roster_ops
                or len(seen_roster_ops) == 257
                or r_cre_h_ro is None
                or r_cre_h_ro > eval_h
                or not rout
                or rout.get("script_pubkey_hex") != exp_r_spk.hex()
                or not self._tx_satisfies_witness_w(r_cre_tx, chain)
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            seen_roster_ops.add(cur_rk)
            rspend = rout.get("spent_by_txid")
            if not rspend:
                if rout.get("absent_from_utxo"):
                    return None, "ORIGIN_STATUS_INCOMPLETE"
                break
            rtx = chain.get_tx(rspend)
            h_rtx_ro = self._tx_confirmed_height(rtx, chain)
            if rtx is not None and (h_rtx_ro is None or h_rtx_ro > eval_h):
                break
            dec_r = self._decode_opreturn_tx(rtx, chain=chain, expected_action="0x0f")
            if (
                dec_r is None
                or h_rtx_ro is None
                or (rtx.get("inputs") and not self._tx_spends_outpoint(rtx, cur_roster_seal))
                or not self._tx_satisfies_witness_w(rtx, chain)
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            if chain.tip_height - h_rtx_ro + 1 < self.operator_min_depth:
                return None, "CHAIN_DEPTH_INSUFFICIENT"
            raw_rrec = roster_records_by_caddr.get(dec_r["commitment"])
            ok_rw, rrec = self._verify_object_wire(raw_rrec, expected_type="seallink-guardian-roster/1") if raw_rrec else (False, None)
            if not ok_rw or not isinstance(rrec, dict):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            rp = rrec["payload"]
            if (
                rp["origin_id"] != origin_id
                or rp["network"] != self.pinned_network
                or rp["genesis"] != self.pinned_genesis
                or rp["prev_revision"] != active_roster["revision"]
                or rp["revision"] != active_roster["revision"] + 1
                or rp["prev_roster_outpoint"] != {"txid": cur_roster_seal["txid"], "vout": cur_roster_seal["vout"]}
                or not _is_allowed_guard_issuer(rp["issuer"])
                or rp["effective_delay_blocks"] < active_roster["appointment_delay_blocks"]
            ):
                return None, "ORIGIN_STATUS_INCOMPLETE"
            r_iss_err = self.verify_issuer_role_at_height(
                rp["issuer"], rrec, "cred", h_rtx_ro, chain, journal=journal, require_custody_chain=True, at_time=_tx_bt(rtx, h_rtx_ro)
            )
            if r_iss_err:
                return None, r_iss_err if r_iss_err in ("CRED_ISSUER_CLOSED", "WIRE_SIGNATURE", "JOURNAL_FENCED", "JOURNAL_LOST") else "ORIGIN_STATUS_INCOMPLETE"
            ok_rc, code_rc = sl.check_guardian_policy_consistency(rp, prev_roster=active_roster)
            if not ok_rc:
                return None, code_rc
            nxt_rout = chain.get_output(rspend, rp["next_roster_vout"])
            exp_nr_spk, _ = sl.compile_script_policy(rp["next_roster_policy"])
            if not nxt_rout or nxt_rout.get("script_pubkey_hex") != exp_nr_spk.hex():
                return None, "ORIGIN_STATUS_INCOMPLETE"
            roster_eff_h = h_rtx_ro + rp["effective_delay_blocks"]
            if eval_h < roster_eff_h:
                break
            # Snapshot revision R's slots at exact transition height roster_eff_h (NEVER past roster_eff_h!)
            prev_slot_states: dict[int, dict[str, Any]] = {}
            for snum in list(slot_states.keys()):
                prev_slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster, max_h=roster_eff_h)
                if prev_slot_states[snum].get("state") == "_journal_err":
                    return None, prev_slot_states[snum]["err"]
                if prev_slot_states[snum].get("state") == "_walk_exhausted":
                    return None, "ORIGIN_STATUS_INCOMPLETE"
            # Build provenance maps of active & vacant outpoints from immediately preceding revision (H-33: supports renumbering!)
            prev_active_by_op: dict[str, dict[str, Any]] = {}
            prev_vacant_by_op: dict[str, dict[str, Any]] = {}
            for ps in prev_slot_states.values():
                if ps.get("state") == "active" and "active_outpoint" in ps:
                    prev_active_by_op[_outpoint_key(ps["active_outpoint"])] = ps
                elif ps.get("state") in ("vacant", "initial_vacant") and "vacant_outpoint" in ps:
                    prev_vacant_by_op[_outpoint_key(ps["vacant_outpoint"])] = ps
            used_carried_ops: set[str] = set()

            active_roster = {
                "revision": rp["revision"],
                "revision_size": rp["revision_size"],
                "disposer_pk": rp["disposer_pk"],
                "arbiter_pk": rp["arbiter_pk"],
                "challenger_pk": rp["challenger_pk"],
                "quorums": rp["quorums"],
                "appointment_delay_blocks": active_roster["appointment_delay_blocks"],
            }
            cur_roster_seal = {
                "txid": rspend,
                "vout": rp["next_roster_vout"],
                "script_policy": rp["next_roster_policy"],
            }
            new_slot_states: dict[int, dict[str, Any]] = {}
            for sspec in rp["slots"]:
                sn = sspec["slot"]
                act = sspec["action"]
                if act == "retain_active":
                    opk = _outpoint_key(sspec["active_outpoint"])
                    prev_s = prev_active_by_op.get(opk)
                    grec = g_by_id.get(sspec["guardian_id"])
                    if (
                        opk in used_carried_ops
                        or not prev_s
                        or prev_s.get("guardian_id") != sspec["guardian_id"]
                        or not grec
                    ):
                        new_slot_states[sn] = {"state": "contested_burned"}
                    else:
                        used_carried_ops.add(opk)
                        new_slot_states[sn] = copy.deepcopy(prev_s)
                elif act == "retain_vacant":
                    opk = _outpoint_key(sspec["vacant_outpoint"])
                    prev_v = prev_vacant_by_op.get(opk)
                    if opk in used_carried_ops or not prev_v:
                        new_slot_states[sn] = {"state": "contested_burned"}
                    else:
                        used_carried_ops.add(opk)
                        new_slot_states[sn] = {"state": "vacant", "vacant_outpoint": sspec["vacant_outpoint"]}
                elif act == "new_vacant":
                    nv_out = chain.get_output(rspend, sspec["new_vacant_vout"])
                    nv_spk, _ = sl.compile_script_policy(sspec["new_vacant_policy"])
                    if not nv_out or nv_out.get("script_pubkey_hex") != nv_spk.hex():
                        new_slot_states[sn] = {"state": "contested_burned"}
                    else:
                        new_slot_states[sn] = {
                            "state": "vacant",
                            "vacant_outpoint": {"txid": rspend, "vout": sspec["new_vacant_vout"]},
                            "min_appoint_height": roster_eff_h,
                        }
            slot_states = new_slot_states

        # Trace final active revision's slots up to eval_h
        for snum in list(slot_states.keys()):
            if slot_states[snum].get("state") != "contested_burned":
                slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster)
                if slot_states[snum].get("state") == "_journal_err":
                    return None, slot_states[snum]["err"]
                if slot_states[snum].get("state") == "_walk_exhausted":
                    return None, "ORIGIN_STATUS_INCOMPLETE"

        return {
            "origin_id": origin_id,
            "capacity": "ward",
            "binding": active_binding,
            "effective_binding": active_binding,
            "active_recovery_seal": active_recovery_seal,
            "recovery_burned": recovery_burned,
            "recovery_events": recovery_events,
            "roster": active_roster,
            "slots": slot_states,
            "opened_majority_unix": opened_majority,
        }, None

    def verify_ward_approvals(
        self,
        env: dict[str, Any],
        ward_state: dict[str, Any],
        chain: ChainView,
        *,
        at_height: int | None = None,
        at_time: int | None = None,
        journal: FencedJournal | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[bool, str | None, dict[str, Any]]:
        """Enforce SL-ORIG-006 + SL-WIRE-013 guardian_approvals[] verification in canonical precedence (L1-09, L1-19, L3-02, L3-54)."""
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return False, cb_err, {}
        j_err = self._check_journal(journal)
        if j_err:
            return False, j_err, {}
        payload = env["payload"]
        if "guardian_context" not in payload or "guardian_approvals" not in env or "signatures" in env:
            return False, "WARD_AUTONOMOUS_FORBIDDEN", {}
        gc = payload["guardian_context"]
        if gc["origin_id"] != ward_state["origin_id"] or gc["ward_name"] != ward_state["binding"]["name"]:
            return False, "ORIGIN_UNVERIFIED", {}
        roster = ward_state["roster"]
        if gc["revision"] != roster["revision"]:
            return False, "GUARDIAN_QUORUM_UNMET", {}

        approvals = env["guardian_approvals"]
        for item in approvals:
            if item["revision"] != gc["revision"]:
                return False, "GUARDIAN_QUORUM_UNMET", {}

        eval_h = chain.tip_height if at_height is None else at_height
        eval_t = chain.now if at_time is None else at_time
        recent_blk_h = (
            chain.raw.get("blocks", {}).get(payload["recent_block"])
            if (at_height is None and isinstance(payload.get("recent_block"), str))
            else None
        )
        verified_slots: list[int] = []
        verified_guardians: list[str] = []
        seen_guardian_regs: set[str] = set()
        seen_signer_pks: set[str] = set()
        opened_maj = ward_state.get("opened_majority_unix")

        # Pass 1 (H-34 / M-6 / L1-19): Validate ALL slot states, terms, distinct registrations, distinct signer keys, & universal origin gate BEFORE 0x0b & sig checks!
        resolved_entries: list[tuple[dict[str, Any], dict[str, Any] | None, str | None, int, dict[str, Any], dict[str, Any]]] = []
        for item in approvals:
            sn = item["slot"]
            st = ward_state["slots"].get(sn)
            if not st or st.get("state") != "active":
                return False, "GUARDIAN_INACTIVE", {}
            if st["guardian_name"] != item["guardian_name"]:
                return False, "GUARDIAN_INACTIVE", {}
            term = st.get("term", {"mode": "indefinite"})
            if term.get("mode") == "calendar":
                if opened_maj is not None and term["not_after_unix"] > opened_maj:
                    return False, "GUARDIAN_INACTIVE", {}
                if eval_h >= term["ceiling_height"] or eval_t >= term["not_after_unix"]:
                    return False, "GUARDIAN_INACTIVE", {}
            gpin = st["guardian_pin"]
            greg = _outpoint_key(gpin["registration"])
            if greg in seen_guardian_regs:
                return False, "GUARDIAN_INACTIVE", {}
            seen_guardian_regs.add(greg)
            # L1-19 / L3-54: Enforce pairwise disjoint signer pubkeys in Pass 1 BEFORE 0x0b closures or signature errors!
            slot_pks = {s["pk"] for s in item["signatures"]["sigs"]}
            if not slot_pks.isdisjoint(seen_signer_pks):
                return False, "GUARDIAN_INACTIVE", {}
            seen_signer_pks |= slot_pks
            # R1 #1 / R2-04 / L1-09: Resolve guardian's link.grant + unconditional universal origin gate (forbid_ward=True)!
            gnrec, gerr = self.resolve_name(
                gpin["name"],
                chain,
                expected_owner_policy=gpin["owner_policy"],
                expected_registration=gpin["registration"],
                at_height=at_height,
                allow_unresolved_voluntary_rebind=bool(origin_bundles_by_oid),
            )
            if gerr or gnrec is None:
                return False, "GUARDIAN_INACTIVE", {}
            rb_err_g = self._verify_rebound_pin(
                gnrec,
                gpin,
                None,
                chain,
                journal,
                origin_bundles_by_oid=origin_bundles_by_oid,
                at_height=at_height,
                at_time=at_time,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err_g:
                return False, "GUARDIAN_INACTIVE", {}
            gpol, rerr = self.resolve_role_policy(
                gnrec, "grant", item["signatures"]["policy"], recent_block_height=recent_blk_h
            )
            if rerr and rerr != "WIRE_SIGNATURE":
                return False, "GUARDIAN_INACTIVE", {}
            resolved_entries.append((item, gpol, rerr, sn, gpin, gnrec))

        # Pass 2 (M-6 / A-17 / D14-M08): Check persisted role closure + policy-scoped 0x0b compromise & cryptographic SignatureSet
        for item, gpol, rerr, sn, gpin, gnrec in resolved_entries:
            if rerr is not None or gpol is None:
                return False, "WIRE_SIGNATURE", {}
            g_role_subj = {
                "name": gpin["name"],
                "policy_sha256": _policy_sha256(gpol),
                "registration": gpin["registration"],
                "role": "grant",
                "subject_kind": "role",
            }
            if journal is not None:
                g_ex_cl = journal.lookup_closure(g_role_subj, cause="CRED_ISSUER_CLOSED")
                if g_ex_cl is not None:
                    g_ex_hc = g_ex_cl.get("subject", {}).get("cutoff_height")
                    if g_ex_hc is None or eval_h >= int(g_ex_hc):
                        return False, "CRED_ISSUER_CLOSED", {}
            min_hc = self._policy_compromised_cutoff(gnrec, gpin, "grant", gpol, chain)
            if min_hc is not None and eval_h >= min_hc:
                if journal is not None and at_height is None:
                    _, jw_err = _record_closure_checked(
                        journal,
                        {**g_role_subj, "cutoff_height": min_hc},
                        "CRED_ISSUER_CLOSED",
                        observed_at=chain.now,
                        observed_height=chain.tip_height,
                    )
                    if jw_err is not None:
                        return False, jw_err, {}
                return False, "CRED_ISSUER_CLOSED", {}
            slot_digest = sl.guardian_approval_digest(payload, sn, gpin["name"])
            ok_s, code_s = sl.verify_signature_set(
                slot_digest, item["signatures"], expected_policy=gpol, obj_type="__guardian_approval__"
            )
            if not ok_s:
                return False, code_s, {}
            verified_slots.append(sn)
            verified_guardians.append(gpin["name"])

        derived_class = sl.derive_guardian_event_class(payload)
        if gc["event_class"] != derived_class:
            return False, "GUARDIAN_QUORUM_UNMET", {}
        req = sl.required_guardian_slots(roster["quorums"][derived_class], roster["revision_size"])
        if len(verified_slots) < req:
            return False, "GUARDIAN_QUORUM_UNMET", {}

        return True, None, {
            "derived_event_class": derived_class,
            "verified_slots": verified_slots,
            "verified_guardians": verified_guardians,
            "verified_revision": roster["revision"],
        }

    # ------------------------------------------------------------------
    # SPEC-05 Assent (multi-ward & anchor-time freshness), Contract, Credential, Notary, Verdict, Termination, Statements
    # ------------------------------------------------------------------

    @staticmethod
    def _pick_origin_bundle_for_oid(
        oid: str,
        origin_bundle: dict[str, Any] | None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any] | None:
        cand = None
        if origin_bundles_by_oid and oid in origin_bundles_by_oid:
            cand = origin_bundles_by_oid[oid]
        elif origin_bundle is not None:
            if oid in origin_bundle and isinstance(origin_bundle[oid], dict) and "origin" in origin_bundle[oid]:
                cand = origin_bundle[oid]
            elif "origin" in origin_bundle and isinstance(origin_bundle["origin"], dict):
                cand = origin_bundle
        if isinstance(cand, dict) and isinstance(cand.get("origin"), dict) and isinstance(cand["origin"].get("payload"), dict):
            try:
                if sl.object_id(cand["origin"]["payload"]) == oid:
                    return cand
            except Exception:
                return None
        return None

    def verify_assent(
        self,
        assent_env: dict[str, Any],
        contract_obj: dict[str, Any],
        origin_bundle: dict[str, Any] | None,
        chain: ChainView,
        *,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        anchor_time: int | None = None,
        anchor_height: int | None = None,
        contract_anchor_txid: str | None = None,
        assent_anchor_txid: str | None = None,
        assent_batch_proof: dict[str, Any] | None = None,
        journal: FencedJournal | None = None,
    ) -> VerifierResult:
        ok_a, a_res = self._verify_object_wire(assent_env, expected_type="seallink-assent/1")
        if not ok_a:
            return VerifierResult("REFUSE", a_res)
        assent_env = a_res
        ok_c, c_res = self._verify_object_wire(contract_obj, expected_type="seallink-contract/1")
        if not ok_c:
            return VerifierResult("REFUSE", c_res)
        contract_obj = c_res
        ap = assent_env["payload"]
        cb_err = self._check_chain_binding(chain)
        if (
            cb_err
            or ap["network"] != self.pinned_network
            or ap["genesis"] != self.pinned_genesis
            or contract_obj["network"] != self.pinned_network
            or contract_obj["genesis"] != self.pinned_genesis
        ):
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        if ap["target_type"] != "seallink-contract/1" or ap["target_id"] != sl.object_id(contract_obj):
            return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
        # D18-DEC-7B: Chain-abstracted block_time_lag_slack_seconds (7200s on Namecoin MTP(11)) on anchored assent freshness
        ref_t = anchor_time if anchor_time is not None else chain.now
        slack_s = self.binding_profile.block_time_lag_slack_seconds if (anchor_time is not None and self.binding_profile is not None) else 0
        if (
            (ap["expires_at"] - ap["issued_at"]) > 259200
            or ap["issued_at"] > ref_t + slack_s
            or ref_t >= ap["expires_at"]
        ):
            return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
        # Locate party strictly by unique party_id AND verify legal role matches (SL-CONT-002 / SL-CONT-004)
        party = None
        for pt in contract_obj.get("parties", []):
            if pt["party_id"] == ap["party_id"]:
                party = pt
                break
        if party is None or party["role"] != ap["party_role"]:
            return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
        if "ward_origin_id" in party:
            ob = self._pick_origin_bundle_for_oid(party["ward_origin_id"], origin_bundle, origin_bundles_by_oid)
            # R1 #1 / R2-04: Reconstruct ward roster, slots, and guardian keys at verified contract (anchor_height, anchor_time)!
            wstate, oerr = self.verify_origin_and_status(
                ob, chain, journal=journal, at_height=anchor_height, at_time=anchor_time
            )
            if oerr:
                return VerifierResult("REFUSE", oerr)
            assert wstate is not None
            wb = wstate.get("effective_binding", wstate["binding"])
            if "name_pin" in party and not _name_pin_equal(wb, party["name_pin"]):
                return VerifierResult("REFUSE", "ORIGIN_BINDING_INVALID")
            if "party_name" in ap and ap["party_name"] != wb["name"]:
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            # H-32: Verify ward's own name existed and matched binding at anchor_height (or tip)
            _, wnerr = self.resolve_name(
                wb["name"],
                chain,
                expected_owner_policy=wb["owner_policy"],
                expected_registration=wb["registration"],
                at_height=anchor_height,
                require_writer=False,
                allow_unresolved_voluntary_rebind=True,
            )
            if wnerr:
                return VerifierResult("REFUSE", wnerr)
            if wstate["capacity"] == "ward":
                # Decision #6b (D17-H04 / SL-CONT-004): Historical ward assent at anchor_height MUST be bound on-chain
                # strictly via confirmed 0x01/0x02 anchor committing content_addr(assent_env) at h_assent <= anchor_height!
                if anchor_height is not None:
                    ward_bound_ok = False
                    if isinstance(assent_anchor_txid, str):
                        aatx = chain.get_tx(assent_anchor_txid)
                        acaddr = sl.content_addr(assent_env)
                        aa_h = self._tx_confirmed_height(aatx, chain)
                        if aa_h is not None and aa_h <= anchor_height:
                            if self._decode_opreturn_tx(aatx, chain=chain, expected_action="0x01", expected_commitment=acaddr) is not None:
                                if not self._tx_satisfies_witness_w(aatx, chain):
                                    return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
                                ward_bound_ok = True
                            elif isinstance(assent_batch_proof, dict):
                                dec_ab = self._decode_opreturn_tx(aatx, chain=chain, expected_action="0x02")
                                if (
                                    dec_ab is not None
                                    and assent_batch_proof.get("leaf_digest") == acaddr
                                    and assent_batch_proof.get("root") == dec_ab["commitment"]
                                    and sl.verify_merkle_proof(assent_batch_proof)
                                ):
                                    if not self._tx_satisfies_witness_w(aatx, chain):
                                        return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
                                    ward_bound_ok = True
                    if not ward_bound_ok:
                        return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
                ok_g, gerr, details = self.verify_ward_approvals(
                    assent_env,
                    wstate,
                    chain,
                    at_height=anchor_height,
                    at_time=anchor_time,
                    journal=journal,
                    origin_bundles_by_oid=origin_bundles_by_oid,
                )
                if not ok_g:
                    return VerifierResult("REFUSE", gerr)
                return VerifierResult("ADMIT", None, outcome="executed", details={**details, "party_id": party["party_id"]})
        if "signing_policy" not in party:
            return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
        # H-32 / D-5 / P0-1 / D17-B02+B04: Verify party_name, name_pin, universal origin/ward/end gate, link.grant, & 0x0b break!
        if "name_pin" in party:
            npin = party["name_pin"]
            if "party_name" in ap and ap["party_name"] != npin["name"]:
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            pnrec, pnerr = self.resolve_name(
                npin["name"],
                chain,
                expected_owner_policy=npin["owner_policy"],
                expected_registration=npin["registration"],
                at_height=anchor_height,
                allow_unresolved_voluntary_rebind=True,
            )
            if pnerr:
                return VerifierResult("REFUSE", pnerr)
            assert pnrec is not None
            eval_h_a = chain.tip_height if anchor_height is None else anchor_height
            rb_err_a = self._verify_rebound_pin(
                pnrec,
                npin,
                origin_bundle,
                chain,
                journal,
                at_height=anchor_height,
                at_time=anchor_time,
                origin_bundles_by_oid=origin_bundles_by_oid,
                forbid_ward=True,
            )
            if rb_err_a:
                return VerifierResult("REFUSE", rb_err_a)
            rpol_p, rerr_p = self.resolve_role_policy(pnrec, "grant", party["signing_policy"])
            if rerr_p or rpol_p != _normalize_policy(party["signing_policy"]):
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            # H-5 (F-07 / H-4): Check 0x0b compromise break unconditionally at eval_h_a (tip when live, anchor_height when anchored)!
            if self._is_policy_compromised_at(pnrec, npin, "grant", rpol_p, eval_h_a, chain):
                return VerifierResult("REFUSE", "CRED_ISSUER_CLOSED")
        ok_s, scode = sl.verify_signature_set(
            sl.signing_digest(ap),
            assent_env.get("signatures", {}),
            expected_policy=party["signing_policy"],
            obj_type="seallink-assent/1",
        )
        if not ok_s:
            return VerifierResult("REFUSE", scode)
        return VerifierResult("ADMIT", None, outcome="executed", details={"party_id": party["party_id"], "party_role": party["role"]})

    def verify_contract_assents(
        self,
        contract_obj: dict[str, Any] | bytes,
        assents: list[dict[str, Any] | bytes],
        origin_bundle: dict[str, Any] | None,
        chain: ChainView,
        *,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        anchor_time: int | None = None,
        anchor_height: int | None = None,
        contract_anchor_txid: str | None = None,
        assent_anchors: dict[str, Any] | None = None,
        journal: FencedJournal | None = None,
    ) -> VerifierResult:
        """Verify strict 1-to-1 signatory coverage across every distinct party_id & distinct party identity (L3-26, L4-11)."""
        ok_c, c_res = self._verify_object_wire(contract_obj, expected_type="seallink-contract/1")
        if not ok_c:
            return VerifierResult("REFUSE", c_res)
        contract_obj = c_res
        cb_err = self._check_chain_binding(chain)
        if cb_err or contract_obj["network"] != self.pinned_network or contract_obj["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        # L3-26 (SPEC-05:28): Enforce pairwise distinct party identities across contract.parties[]!
        idents = [self._party_identity_key(pt) for pt in contract_obj["parties"]]
        if len(idents) != len(set(idents)):
            return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
        expected_ids = {pt["party_id"] for pt in contract_obj["parties"]}
        covered: set[str] = set()
        for a in assents:
            ok_a, a_res = self._verify_object_wire(a, expected_type="seallink-assent/1")
            if not ok_a:
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            pid_hint = a_res["payload"]["party_id"]
            a_anc = assent_anchors.get(pid_hint) if isinstance(assent_anchors, dict) else None
            a_txid = a_anc if isinstance(a_anc, str) else (a_anc.get("txid") if isinstance(a_anc, dict) else None)
            a_bp = a_anc.get("batch_proof") if isinstance(a_anc, dict) else None
            ares = self.verify_assent(
                a_res,
                contract_obj,
                origin_bundle,
                chain,
                origin_bundles_by_oid=origin_bundles_by_oid,
                anchor_time=anchor_time,
                anchor_height=anchor_height,
                contract_anchor_txid=contract_anchor_txid,
                assent_anchor_txid=a_txid,
                assent_batch_proof=a_bp,
                journal=journal,
            )
            if ares.verdict != "ADMIT":
                rc_a = ares.refusal_code or "CONTRACT_ASSENT_INVALID"
                # L4-11: Propagate ALL CHAIN_* and JOURNAL_* refusals plus origin/ward/guardian/issuer closures!
                if rc_a.startswith("CHAIN_") or rc_a.startswith("JOURNAL_") or rc_a in (
                    "WARD_AUTONOMOUS_FORBIDDEN",
                    "ORIGIN_UNVERIFIED",
                    "ORIGIN_BINDING_INVALID",
                    "ORIGIN_STATUS_INCOMPLETE",
                    "SUBJECT_ENDED",
                    "GUARDIAN_INACTIVE",
                    "GUARDIAN_QUORUM_UNMET",
                    "CRED_ISSUER_CLOSED",
                ):
                    return VerifierResult("REFUSE", rc_a)
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            pid = a_res["payload"]["party_id"]
            if pid in covered:
                return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
            covered.add(pid)
        if covered != expected_ids:
            return VerifierResult("REFUSE", "CONTRACT_ASSENT_INVALID")
        return VerifierResult("ADMIT", None, outcome="executed", details={"covered_party_ids": sorted(covered)})

    def verify_credential(
        self,
        cred_env: dict[str, Any],
        anchor_txid: str | None,
        chain: ChainView,
        supported_kinds: set[str] | None = None,
        *,
        journal: FencedJournal | None = None,
        withdrawal_doc: dict[str, Any] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        issuer_origin_bundle: dict[str, Any] | None = None,
        log_ctx: dict[str, Any] | None = None,
        allow_reinstatement: bool = True,
        heartbeat_max_blocks: int | None = None,
        expected_log_id: str | None = None,
        _step_budget: list[int] | None = None,
    ) -> VerifierResult:
        """Execute SPEC-05 §4.2 deterministic 8-step credential verification order (0x09 eternal/revocable & 0x14 log_tracked)."""
        # 1. Wire & closed Draft 2020-12 schema check
        ok_w, w_res = self._verify_object_wire(cred_env, expected_type="seallink-credential/1")
        if not ok_w:
            return VerifierResult("REFUSE", w_res)
        cred_env = w_res
        cp = cred_env["payload"]
        cred_id = sl.object_id(cp)
        # 2. Supported kind
        if supported_kinds is not None and cp["credential_kind"] not in supported_kinds:
            return VerifierResult("REFUSE", "WIRE_TYPE")
        # 3. Chain match
        cb_err = self._check_chain_binding(chain)
        if cb_err or cp["network"] != self.pinned_network or cp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=2)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        # 4. Anchor: either 0x14 transparency/denial log (log_tracked) OR signed-form 0x09 anchor (eternal/revocable)
        lt_det: dict[str, Any] = {}
        if cp["lifecycle"] == "log_tracked":
            ok_lt, lt_err, lt_det = self._verify_log_tracked_item(
                cred_env,
                cp["log_id"],
                "cred",
                cp["issuer"],
                f"cred:{cred_id}|*",
                log_ctx,
                chain,
                journal=journal,
                allow_reinstatement=allow_reinstatement,
                revoked_err="LOG_ENTRY_REVOKED",
                heartbeat_max_blocks=heartbeat_max_blocks,
                expected_log_id=expected_log_id,
                origin_bundle=issuer_origin_bundle,
                _step_budget=budget,
            )
            if not ok_lt:
                return VerifierResult("REFUSE", lt_err)
            h_anchor = int(lt_det["item_height"])
        else:
            atx = chain.get_tx(anchor_txid) if anchor_txid else None
            if self._decode_opreturn_tx(atx, chain=chain, expected_action="0x09", expected_commitment=sl.content_addr(cred_env)) is None:
                return VerifierResult("REFUSE", "CRED_ANCHOR_MISSING")
            h_anchor_opt = self._tx_confirmed_height(atx, chain)
            assert h_anchor_opt is not None
            h_anchor = h_anchor_opt
            if not self._tx_satisfies_witness_w(atx, chain):
                return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
            if chain.tip_height - h_anchor + 1 < self.operator_min_depth:
                return VerifierResult("REFUSE", "CHAIN_DEPTH_INSUFFICIENT")
        # 5. Subject verification: eternal AND log_tracked check subject historically at h_anchor (SPEC-05 §4.2, D18-H03)
        subj = cp["subject"]
        is_hist_subj = cp["lifecycle"] in ("eternal", "log_tracked")
        h_anchor_bt: int | None = None
        if is_hist_subj:
            bt_map_c = chain.raw.get("block_times", {})
            bt_v_c = bt_map_c.get(str(h_anchor))
            if bt_v_c is None:
                bt_v_c = bt_map_c.get(h_anchor)
            if bt_v_c is not None and not isinstance(bt_v_c, bool):
                h_anchor_bt = int(bt_v_c)
        if subj.get("mode") == "name":
            eval_s_h = h_anchor if is_hist_subj else None
            snrec, serr = self.resolve_name(
                subj["name_pin"]["name"],
                chain,
                expected_owner_policy=subj["name_pin"]["owner_policy"],
                expected_registration=subj["name_pin"]["registration"],
                at_height=eval_s_h,
                allow_unresolved_voluntary_rebind=(origin_bundle is not None),
            )
            if serr:
                return VerifierResult("REFUSE", serr)
            if snrec is not None:
                # D18-H03: NEVER skip 0x0c/0x13 binding verification at at_height=h_anchor (post-h_anchor SUBJECT_ENDED is still tolerated via at_height=h_anchor!)
                rb_err_s = self._verify_rebound_pin(
                    snrec,
                    subj["name_pin"],
                    origin_bundle,
                    chain,
                    journal,
                    at_height=eval_s_h,
                    at_time=h_anchor_bt,
                    forbid_ward=False,
                )
                if rb_err_s:
                    return VerifierResult("REFUSE", rb_err_s)
        elif subj.get("mode") == "origin":
            wstate, oerr = self.verify_origin_and_status(
                origin_bundle,
                chain,
                journal=journal,
                at_height=h_anchor if is_hist_subj else None,
                at_time=h_anchor_bt,
                historical_existence_only=is_hist_subj,
            )
            if oerr:
                return VerifierResult("REFUSE", oerr)
            assert wstate is not None
            if wstate["origin_id"] != subj["origin_id"]:
                return VerifierResult("REFUSE", "ORIGIN_UNVERIFIED")
        # 6. Issuer history, owner_policy, link.cred policy (already verified inside _verify_log_tracked_item for log_tracked)
        if cp["lifecycle"] != "log_tracked":
            iss = cp["issuer"]
            i_err = self.verify_issuer_role_at_height(
                iss,
                cred_env,
                "cred",
                h_anchor,
                chain,
                resolve_at_tip=(cp["lifecycle"] != "eternal"),
                journal=journal,
                origin_bundle=issuer_origin_bundle,
                at_time=h_anchor_bt if cp["lifecycle"] == "eternal" else None,
            )
            if i_err:
                return VerifierResult("REFUSE", i_err)
        # 7. Height window AND calendar not_after_unix check
        if chain.tip_height < cp["not_before_height"]:
            return VerifierResult("REFUSE", "CRED_WINDOW_CLOSED")
        if "not_after_height" in cp and chain.tip_height >= cp["not_after_height"]:
            return VerifierResult("REFUSE", "CRED_WINDOW_CLOSED")
        if "not_after_unix" in cp and chain.now >= cp["not_after_unix"]:
            return VerifierResult("REFUSE", "CRED_WINDOW_CLOSED")
        # 8. Persisted durable credential closure check AND revocable seal state (L2-14: verify seal confirmation & script BEFORE 0x0a closure!)
        if journal is not None:
            ccl = journal.lookup_closure({"subject_id": cred_id, "subject_kind": "credential"}, legacy_key=cred_id)
            if ccl is not None:
                return VerifierResult("REFUSE", ccl["cause"])
        if cp["lifecycle"] == "revocable":
            seal = cp["revocation_seal"]
            try:
                exp_spk_hex = sl.compile_script_policy(seal["script_policy"])[0].hex()
            except ValueError:
                exp_spk_hex = ""
            seal_tx = chain.get_tx(seal["txid"])
            seal_h = self._tx_confirmed_height(seal_tx, chain)
            out = chain.get_output(seal["txid"], seal["vout"])
            if seal_h is not None and out and out.get("script_pubkey_hex") == exp_spk_hex and out.get("spent_by_txid"):
                stxid = out["spent_by_txid"]
                stx = chain.get_tx(stxid)
                dec_w = self._decode_opreturn_tx(stx, chain=chain, require_confirmed=False, expected_action="0x0a")
                if dec_w is not None:
                    if not self._tx_satisfies_witness_w(seal_tx, chain) or not self._tx_satisfies_witness_w(stx, chain):
                        return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
                    if withdrawal_doc is not None:
                        ok_wd, wd_res = self._verify_object_wire(withdrawal_doc, expected_type="seallink-credential-withdrawal/1")
                        if not ok_wd or wd_res.get("credential_id") != cred_id or wd_res.get("genesis") != self.pinned_genesis or sl.signing_digest(wd_res).hex() != dec_w["commitment"]:
                            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                    if journal is not None:
                        _, jw_err = _record_closure_checked(
                            journal,
                            {"subject_id": cred_id, "subject_kind": "credential"},
                            "CRED_REVOKED_FOR_CAUSE",
                            observed_at=chain.now,
                            observed_height=chain.tip_height,
                            spend_txid=stxid,
                        )
                        if jw_err:
                            return VerifierResult("REFUSE", jw_err)
                    return VerifierResult("REFUSE", "CRED_REVOKED_FOR_CAUSE")
            _, serr, _ = self.evaluate_seal(
                seal, chain, required_depth=self.operator_min_depth, journal=journal, subject_id=cred_id, subject_kind="credential"
            )
            if serr:
                return VerifierResult("REFUSE", serr)
        return VerifierResult("ADMIT", None, outcome="executed", details=lt_det)

    def verify_notary_act(
        self,
        notary_env: dict[str, Any],
        anchor_txid: str | None,
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        allowed_notaries: list[dict[str, Any]] | None = None,
        expected_notary_name: str | None = None,
        expected_child_binding: dict[str, Any] | None = None,
        log_ctx: dict[str, Any] | None = None,
        allow_reinstatement: bool = True,
        heartbeat_max_blocks: int | None = None,
        expected_log_id: str | None = None,
        contract_obj: dict[str, Any] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
    ) -> VerifierResult:
        """Execute SPEC-05 §5 deterministic seallink-notary/1 verification (0x04/0x05/0x0b/0x14)."""
        ok_w, w_res = self._verify_object_wire(notary_env, expected_type="seallink-notary/1")
        if not ok_w:
            return VerifierResult("REFUSE", w_res)
        notary_env = w_res
        np = notary_env["payload"]
        act_id = sl.object_id(np)
        cb_err = self._check_chain_binding(chain)
        if cb_err or np["network"] != self.pinned_network or np["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        if np.get("act_kind") == "artifact-notarization":
            if np["target_sha256"] != sl.artifact_target_id(np["details"]["artifact_identity"]):
                return VerifierResult("REFUSE", "WIRE_MEMBER")
        if np.get("act_kind") == "contract-ruling" and contract_obj is not None:
            ok_co, co_res = self._verify_object_wire(contract_obj, expected_type="seallink-contract/1")
            if not ok_co:
                return VerifierResult("REFUSE", co_res)
            if co_res["network"] != self.pinned_network or co_res["genesis"] != self.pinned_genesis:
                return VerifierResult("REFUSE", "CHAIN_MISMATCH")
            if sl.object_id(co_res) != np["target_sha256"]:
                return VerifierResult("REFUSE", "CONTRACT_ID_MISMATCH")
            dci = np["details"].get("disclosed_clause_indices", [])
            if any(i >= len(co_res["clause_commitments"]) for i in dci):
                return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
        notary_pin = np["notary"]
        if expected_notary_name is not None and notary_pin["name"] != expected_notary_name:
            return VerifierResult("REFUSE", "NOTARY_REQUIRED")
        if allowed_notaries is not None and not any(_name_pin_equal(notary_pin, an) for an in allowed_notaries):
            return VerifierResult("REFUSE", "NOTARY_REQUIRED")
        if expected_child_binding is not None:
            det = np.get("details", {})
            if (
                np.get("act_kind") != "child-within-parent"
                or det.get("parent_grant_id") != expected_child_binding["parent_grant_id"]
                or det.get("child_grant_id") != expected_child_binding["child_grant_id"]
                or det.get("ordinal") != expected_child_binding["ordinal"]
            ):
                return VerifierResult("REFUSE", "NOTARY_REQUIRED")
        if journal is not None:
            ncl = journal.lookup_closure({"subject_id": act_id, "subject_kind": "credential"}, legacy_key=act_id)
            if ncl is not None:
                return VerifierResult("REFUSE", ncl["cause"])
        if np["lifecycle"] == "log_tracked":
            ok_lt, lt_err, lt_det = self._verify_log_tracked_item(
                notary_env,
                np["log_id"],
                "notary",
                notary_pin,
                f"act:{act_id}|*",
                log_ctx,
                chain,
                journal=journal,
                allow_reinstatement=allow_reinstatement,
                revoked_err="LOG_ENTRY_REVOKED",
                heartbeat_max_blocks=heartbeat_max_blocks,
                expected_log_id=expected_log_id,
                origin_bundle=origin_bundle,
                _step_budget=budget,
            )
            if not ok_lt:
                return VerifierResult("REFUSE", lt_err)
            return VerifierResult("ADMIT", None, outcome="executed", details={"notary_act_id": act_id, "act_kind": np["act_kind"], **lt_det})
        atx = chain.get_tx(anchor_txid) if anchor_txid else None
        if self._decode_opreturn_tx(atx, chain=chain, expected_action="0x04", expected_commitment=sl.content_addr(notary_env)) is None:
            return VerifierResult("REFUSE", "CRED_ANCHOR_MISSING")
        h_anchor_opt = self._tx_confirmed_height(atx, chain)
        assert h_anchor_opt is not None
        h_anchor = h_anchor_opt
        if not self._tx_satisfies_witness_w(atx, chain):
            return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
        if chain.tip_height - h_anchor + 1 < self.operator_min_depth:
            return VerifierResult("REFUSE", "CHAIN_DEPTH_INSUFFICIENT")
        n_err = self.verify_issuer_role_at_height(
            notary_pin, notary_env, "notary", h_anchor, chain, resolve_at_tip=(np["lifecycle"] != "eternal"), journal=journal, origin_bundle=origin_bundle
        )
        if n_err:
            return VerifierResult("REFUSE", n_err)
        if np["lifecycle"] == "revocable":
            seal = np["notary_seal"]
            try:
                exp_spk_hex = sl.compile_script_policy(seal["script_policy"])[0].hex()
            except ValueError:
                exp_spk_hex = ""
            seal_tx = chain.get_tx(seal["txid"])
            seal_h = self._tx_confirmed_height(seal_tx, chain)
            out = chain.get_output(seal["txid"], seal["vout"])
            if seal_h is not None and out and out.get("script_pubkey_hex") == exp_spk_hex and out.get("spent_by_txid"):
                stxid = out["spent_by_txid"]
                stx = chain.get_tx(stxid)
                dec_w = self._decode_opreturn_tx(stx, chain=chain, require_confirmed=False, expected_action="0x05")
                if dec_w is not None:
                    if not self._tx_satisfies_witness_w(seal_tx, chain) or not self._tx_satisfies_witness_w(stx, chain):
                        return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
                    if journal is not None:
                        _, jw_err = _record_closure_checked(
                            journal,
                            {"subject_id": act_id, "subject_kind": "credential"},
                            "CRED_REVOKED_FOR_CAUSE",
                            observed_at=chain.now,
                            observed_height=chain.tip_height,
                            spend_txid=stxid,
                        )
                        if jw_err:
                            return VerifierResult("REFUSE", jw_err)
                    return VerifierResult("REFUSE", "CRED_REVOKED_FOR_CAUSE")
            _, serr, _ = self.evaluate_seal(
                seal, chain, required_depth=self.operator_min_depth, journal=journal, subject_id=act_id, subject_kind="credential"
            )
            if serr:
                return VerifierResult("REFUSE", serr)
        return VerifierResult("ADMIT", None, outcome="executed", details={"notary_act_id": act_id, "act_kind": np["act_kind"]})

    # ------------------------------------------------------------------
    # SPEC-05 §6..§8 Transparency/Denial Logs (0x14), Fraud Proofs & Releases
    # ------------------------------------------------------------------

    def _verify_0x14_tx_layout_and_spend(
        self,
        cp_txid: str | None,
        cp_caddr: str,
        prev_op: dict[str, Any],
        chain: ChainView,
        *,
        min_depth: int,
    ) -> tuple[dict[str, Any] | None, int | None, dict[str, Any] | None, str | None]:
        """Verify confirmed active-chain 0x14 OP_RETURN at canonical vout 0, min_depth, and prev_log_outpoint spend (SPEC-05 §8, D17-B05)."""
        cp_tx = chain.get_tx(cp_txid) if isinstance(cp_txid, str) else None
        if self._decode_opreturn_tx(cp_tx, chain=chain, expected_action="0x14", expected_commitment=cp_caddr) is None:
            return None, None, None, "CRED_ANCHOR_MISSING"
        assert cp_tx is not None and cp_txid is not None
        if isinstance(cp_tx.get("opreturns"), list):
            for op_it in cp_tx["opreturns"]:
                if isinstance(op_it, dict) and sl.is_slnk_opreturn(bytes.fromhex(op_it.get("script_pubkey_hex", ""))):
                    if "vout" in op_it and int(op_it["vout"]) != 0:
                        return None, None, None, "CHAIN_FRAME_INVALID"
        outs_map_0 = cp_tx.get("outputs")
        if isinstance(outs_map_0, dict):
            for _vk0, _ov0 in outs_map_0.items():
                if isinstance(_ov0, dict) and isinstance(_ov0.get("script_pubkey_hex"), str) and _ov0["script_pubkey_hex"].lower().startswith("6a"):
                    try:
                        _sb0 = bytes.fromhex(_ov0["script_pubkey_hex"])
                    except ValueError:
                        return None, None, None, "CHAIN_FRAME_INVALID"
                    if sl.is_slnk_opreturn(_sb0) and str(_vk0) != "0":
                        return None, None, None, "CHAIN_FRAME_INVALID"
            if "0" in outs_map_0:
                v0_spk = outs_map_0["0"].get("script_pubkey_hex", "") if isinstance(outs_map_0["0"], dict) else ""
                if not v0_spk.startswith("6a"):
                    return None, None, None, "CHAIN_FRAME_INVALID"
        h_cp_opt = self._tx_confirmed_height(cp_tx, chain)
        assert h_cp_opt is not None
        if not self._tx_satisfies_witness_w(cp_tx, chain):
            return None, None, None, "CHAIN_TX_CONSTRUCTION"
        if chain.tip_height - h_cp_opt + 1 < min_depth:
            return None, None, None, "CHAIN_DEPTH_INSUFFICIENT"
        prev_out = chain.get_output(prev_op["txid"], prev_op["vout"])
        spent_ok = (
            bool(prev_out)
            and ((prev_out.get("spent_by_txid") == cp_txid) or self._tx_spends_outpoint(cp_tx, prev_op))
            and not (prev_out.get("spent_by_txid") and prev_out["spent_by_txid"] != cp_txid)
            and not (cp_tx.get("inputs") and not self._tx_spends_outpoint(cp_tx, prev_op))
        )
        if not spent_ok:
            return None, None, None, "CHAIN_FRAME_INVALID"
        return cp_tx, h_cp_opt, prev_out, None

    def _authenticate_predecessor_chain(
        self,
        start_pred_lid: str | None,
        child_gen_op: dict[str, Any],
        role: str,
        issuer_pin: dict[str, Any],
        chain: ChainView,
        *,
        predecessor_chain: list[dict[str, Any]] | None = None,
        predecessor_terminal_checkpoint: dict[str, Any] | None = None,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        expected_first_denials_root: str | None = None,
        _step_budget: list[int] | None = None,
        _verified_nodes: set[tuple[str, int, str]] | None = None,
    ) -> tuple[set[str], str | None, dict[str, dict[str, Any]], str | None]:
        """Iteratively authenticate an O(1) log handover predecessor chain (<= 64 cold hops, unlimited persisted journal handovers, D18-DEC-3)."""
        pred_items: list[dict[str, Any]] = []
        if isinstance(predecessor_chain, list):
            pred_items = list(predecessor_chain)
        elif isinstance(predecessor_terminal_checkpoint, dict):
            pred_items = [predecessor_terminal_checkpoint]

        # Pass 1: Walk top-down collecting cold hops (<= 64, cycle-free) and locating oldest anchor (genesis log or persisted journal head)
        hops: list[tuple[str, dict[str, Any], str, dict[str, Any]]] = []
        seen_lids: set[str] = set()
        cur_pred_lid: str | None = start_pred_lid
        cur_child_gen_op: dict[str, Any] = child_gen_op
        idx = 0
        tail_journal_dr: str | None = None
        pred_cps_by_lid: dict[str, dict[str, Any]] = {}
        while cur_pred_lid is not None:
            if cur_pred_lid in seen_lids:
                return set(), None, {}, "CHAIN_FRAME_INVALID"
            if journal is not None and journal.lookup_closure({"log_id": cur_pred_lid, "role": role, "subject_kind": "log"}) is not None:
                return set(), None, {}, "LOG_COMPROMISED"
            if idx < len(pred_items):
                if len(hops) == 64:
                    return set(), None, {}, "CHAIN_FRAME_INVALID"
                pt_ent = pred_items[idx]
                pt_cp = pt_ent.get("checkpoint") if isinstance(pt_ent, dict) else None
                pt_txid = pt_ent.get("checkpoint_txid") if isinstance(pt_ent, dict) else None
                ok_pt, pt_res = self._verify_object_wire(pt_cp, expected_type="seallink-log-checkpoint/1")
                if not ok_pt:
                    return set(), None, {}, "CHAIN_FRAME_INVALID"
                pt_cp = pt_res
                pt_p = pt_cp["payload"]
                if (
                    pt_p["log_id"] != cur_pred_lid
                    or pt_p["role"] != role
                    or pt_p["terminal"] is not True
                    or "handover_next_policy" not in pt_p
                    or cur_child_gen_op != {"txid": pt_txid, "vout": 1}
                    or not _same_actor_reg(pt_p["issuer"], issuer_pin)
                ):
                    return set(), None, {}, "CHAIN_FRAME_INVALID"
                hops.append((cur_pred_lid, pt_cp, pt_txid, cur_child_gen_op))
                pred_cps_by_lid[cur_pred_lid] = pt_cp
                seen_lids.add(cur_pred_lid)
                cur_child_gen_op = pt_p["genesis_seal_outpoint"]
                cur_pred_lid = pt_p.get("predecessor_log_id")
                idx += 1
            elif journal is not None:
                ex_pred = journal.log_heads.get(cur_pred_lid)
                if (
                    ex_pred is None
                    or ex_pred["role"] != role
                    or ex_pred["terminal"] is not True
                    or ex_pred.get("handover_next_outpoint") != cur_child_gen_op
                    or ex_pred.get("issuer_name") != issuer_pin["name"]
                    or ex_pred.get("issuer_registration") != issuer_pin["registration"]
                ):
                    return set(), None, {}, "CHAIN_FRAME_INVALID"
                if tail_journal_dr is None and idx == len(hops):
                    tail_journal_dr = ex_pred["denials_root"]
                jh_payload_p: dict[str, Any] = {
                    "checkpoints_root": ex_pred["checkpoints_root"],
                    "denials_root": ex_pred["denials_root"],
                    "log_id": cur_pred_lid,
                    "seq": ex_pred["max_seq"],
                }
                if ex_pred.get("predecessor_log_id") is not None:
                    jh_payload_p["predecessor_log_id"] = ex_pred["predecessor_log_id"]
                pred_cps_by_lid[cur_pred_lid] = {
                    "_journal_head": True,
                    "_checkpoint_id": ex_pred["checkpoint_id"],
                    "_checkpoint_object_id": ex_pred["checkpoint_object_id"],
                    "_checkpoint_state_id": ex_pred.get("checkpoint_state_id", ex_pred["checkpoint_object_id"]),
                    "payload": jh_payload_p,
                }
                seen_lids.add(cur_pred_lid)
                cur_pred_lid = ex_pred.get("predecessor_log_id")
                idx += 1
                # D18-DEC-3(1): Persisted terminal journal heads NEVER count against the 64-hop cold stateless walk ceiling!
                while cur_pred_lid is not None:
                    if cur_pred_lid in seen_lids:
                        return set(), None, {}, "CHAIN_FRAME_INVALID"
                    if journal.lookup_closure({"log_id": cur_pred_lid, "role": role, "subject_kind": "log"}) is not None:
                        return set(), None, {}, "LOG_COMPROMISED"
                    ex_anc = journal.log_heads.get(cur_pred_lid)
                    if (
                        ex_anc is None
                        or ex_anc["role"] != role
                        or ex_anc["terminal"] is not True
                        or ex_anc.get("issuer_name") != issuer_pin["name"]
                        or ex_anc.get("issuer_registration") != issuer_pin["registration"]
                    ):
                        return set(), None, {}, "CHAIN_FRAME_INVALID"
                    jh_payload_a: dict[str, Any] = {
                        "checkpoints_root": ex_anc["checkpoints_root"],
                        "denials_root": ex_anc["denials_root"],
                        "log_id": cur_pred_lid,
                        "seq": ex_anc["max_seq"],
                    }
                    if ex_anc.get("predecessor_log_id") is not None:
                        jh_payload_a["predecessor_log_id"] = ex_anc["predecessor_log_id"]
                    pred_cps_by_lid[cur_pred_lid] = {
                        "_journal_head": True,
                        "_checkpoint_id": ex_anc["checkpoint_id"],
                        "_checkpoint_object_id": ex_anc["checkpoint_object_id"],
                        "_checkpoint_state_id": ex_anc.get("checkpoint_state_id", ex_anc["checkpoint_object_id"]),
                        "payload": jh_payload_a,
                    }
                    seen_lids.add(cur_pred_lid)
                    cur_pred_lid = ex_anc.get("predecessor_log_id")
                break
            else:
                return set(), None, {}, "CHAIN_FRAME_INVALID"

        # Reject trailing unverified entries in predecessor_chain (SPEC-05 §6)
        if len(hops) != len(pred_items):
            return set(), None, {}, "CHAIN_FRAME_INVALID"

        # Pass 2: Verify presented hops strictly bottom-up in O(n) (ZERO recursion!)
        known_pred_dr: str | None = tail_journal_dr
        for _lid, pt_cp, pt_txid, _cgo in reversed(hops):
            if (
                pt_cp["payload"]["seq"] == 1
                and known_pred_dr is not None
                and pt_cp["payload"]["predecessor_terminal_denials_root"] != known_pred_dr
            ):
                return set(), None, {}, "CHAIN_FRAME_INVALID"
            pt_res = self.verify_log_checkpoint(
                pt_cp,
                pt_txid,
                chain,
                journal=journal,
                is_head=False,
                origin_bundle=origin_bundle,
                _verified_pred_denials_root=known_pred_dr,
                _step_budget=_step_budget,
                _verified_nodes=_verified_nodes,
            )
            if pt_res.verdict != "ADMIT":
                if pt_res.refusal_code in ("LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED", "CHAIN_TX_CONSTRUCTION"):
                    return set(), None, {}, pt_res.refusal_code
                return set(), None, {}, "CHAIN_FRAME_INVALID"
            known_pred_dr = pt_cp["payload"]["denials_root"]

        first_pred_dr = hops[0][1]["payload"]["denials_root"] if hops else tail_journal_dr
        if first_pred_dr is None or (expected_first_denials_root is not None and first_pred_dr != expected_first_denials_root):
            return set(), None, {}, "CHAIN_FRAME_INVALID"
        return seen_lids, first_pred_dr, pred_cps_by_lid, None

    def _verify_state_record_inclusion_height(
        self,
        state_record: dict[str, Any],
        stype: str,
        inclusion: dict[str, Any],
        log_id: str,
        role: str,
        issuer_pin: dict[str, Any],
        target_cp: dict[str, Any],
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        valid_log_ids: set[str] | None = None,
        predecessor_chain: list[dict[str, Any]] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
        _verified_nodes: set[tuple[str, int, str]] | None = None,
    ) -> tuple[int | None, str | None, int | None]:
        """Verify StateRecordInclusion proving state_record entered batch_root at ancestor cp_intro <= target_cp.
        Returns (confirmed_height, err_code, intro_seq).
        """
        inc_cp = inclusion.get("checkpoint")
        inc_txid = inclusion.get("checkpoint_txid")
        inc_bp = inclusion.get("batch_proof")
        if not isinstance(inc_cp, dict) or not isinstance(inc_txid, str) or not isinstance(inc_bp, dict):
            return None, None, None
        inc_pred_chain = predecessor_chain
        inc_lid_hint = inc_cp.get("payload", {}).get("log_id") if isinstance(inc_cp.get("payload"), dict) else None
        if isinstance(predecessor_chain, list) and inc_lid_hint is not None and inc_lid_hint != target_cp["payload"]["log_id"]:
            for p_i, p_e in enumerate(predecessor_chain):
                if isinstance(p_e, dict) and isinstance(p_e.get("checkpoint"), dict):
                    if p_e["checkpoint"].get("payload", {}).get("log_id") == inc_lid_hint:
                        inc_pred_chain = predecessor_chain[p_i + 1 :] or None
                        break
        inc_res = self.verify_log_checkpoint(
            inc_cp, inc_txid, chain, journal=journal, is_head=False,
            predecessor_chain=inc_pred_chain, origin_bundle=origin_bundle,
            _step_budget=_step_budget, _verified_nodes=_verified_nodes,
        )
        if inc_res.verdict != "ADMIT":
            return None, inc_res.refusal_code, None
        icp = inc_cp["payload"]
        tcp = target_cp["payload"]
        icp_sid = sl.checkpoint_state_id(icp)
        tcp_sid = sl.checkpoint_state_id(tcp)
        k_byte = 0x02 if stype == "seallink-log-revocation/1" else 0x03
        exp_leaf = sl.log_entry_digest(k_byte, sl.content_addr(state_record))
        cpr = inclusion.get("checkpoints_proof")
        valid_lids = valid_log_ids if valid_log_ids is not None else {log_id}
        same_log = icp["log_id"] == tcp["log_id"]
        if same_log:
            anc_ok = (
                icp_sid == tcp_sid
                if icp["seq"] == tcp["seq"]
                else (
                    isinstance(cpr, dict)
                    and cpr.get("leaf_index") == icp["seq"] - 1
                    and cpr.get("tree_size") == tcp["seq"] - 1
                    and sl.rfc9162_verify_inclusion(sl.ckpt_leaf(icp["seq"], icp_sid), cpr["leaf_index"], cpr["tree_size"], cpr.get("hashes", []), tcp["checkpoints_root"])
                )
            )
        else:
            anc_ok = icp["log_id"] in valid_lids
        if (
            icp["log_id"] not in valid_lids
            or icp["role"] != role
            or not _same_actor_reg(icp["issuer"], issuer_pin)
            or inc_bp.get("root") != icp["batch_root"]
            or inc_bp.get("leaf_digest") != exp_leaf
            or not sl.verify_merkle_proof(inc_bp)
            or not anc_ok
        ):
            return None, None, None
        return int(inc_res.details["confirmed_height"]), None, int(icp["seq"])

    def _check_smt_denial(
        self,
        smt_proof: Any,
        denials_root: str,
        denial_key: str,
        state_record: Any,
        log_id: str,
        role: str,
        issuer_pin: dict[str, Any],
        h_head: int,
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        allow_reinstatement: bool = True,
        proof_err: str = "CHAIN_FRAME_INVALID",
        revoked_err: str = "LOG_ENTRY_REVOKED",
        state_record_inclusion: dict[str, Any] | None = None,
        head_cp: dict[str, Any] | None = None,
        valid_log_ids: set[str] | None = None,
        predecessor_chain: list[dict[str, Any]] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
        _verified_nodes: set[tuple[str, int, str]] | None = None,
    ) -> str | None:
        """Verify canonical Fixed-Depth-256 SMT proof & optional LogStateRecord (reversible LOG_ENTRY_REVOKED when denied)."""
        if (
            not isinstance(smt_proof, dict)
            or smt_proof.get("root") != denials_root
            or smt_proof.get("key_str") != denial_key
            or not sl.smt_verify_proof(smt_proof)
        ):
            return proof_err
        if smt_proof["state"] == "absent":
            return None
        if not isinstance(state_record, (dict, bytes, bytearray)):
            return proof_err
        ok_sr, sr_res = self._verify_object_wire(state_record)
        if not ok_sr:
            return proof_err
        state_record = sr_res
        sp = state_record.get("payload", {})
        stype = sp.get("type")
        valid_lids = valid_log_ids if valid_log_ids is not None else {log_id}
        if (
            stype not in ("seallink-log-revocation/1", "seallink-log-reinstatement/1")
            or sl.content_addr(state_record) != smt_proof["value"]
            or sp["network"] != self.pinned_network
            or sp["genesis"] != self.pinned_genesis
            or sp["role"] != role
            or sp["log_id"] not in valid_lids
            or sp["denial_key"] != denial_key
            or not _same_actor_reg(sp["issuer"], issuer_pin)
        ):
            return proof_err
        h_verify = h_head
        _PROPAGATE_ERRS = ("CRED_ISSUER_CLOSED", "LOG_COMPROMISED", "JOURNAL_LOST", "JOURNAL_FENCED")
        if state_record_inclusion is not None:
            if not isinstance(head_cp, dict):
                return proof_err
            h_inc, inc_err, _ = self._verify_state_record_inclusion_height(
                state_record, stype, state_record_inclusion, log_id, role, issuer_pin, head_cp, chain,
                journal=journal, valid_log_ids=valid_lids, predecessor_chain=predecessor_chain,
                origin_bundle=origin_bundle, _step_budget=_step_budget, _verified_nodes=_verified_nodes,
            )
            if inc_err or h_inc is None:
                return inc_err if inc_err in _PROPAGATE_ERRS else proof_err
            h_verify = h_inc
        s_err = self.verify_issuer_role_at_height(sp["issuer"], state_record, role, h_verify, chain, journal=journal, origin_bundle=origin_bundle)
        if s_err:
            return s_err if s_err in _PROPAGATE_ERRS else proof_err
        if stype == "seallink-log-revocation/1" or not allow_reinstatement:
            return revoked_err
        return None

    _P2A_SPK_HEX = "51024e73"

    @staticmethod
    def _advance_rfc9162_peaks(peaks: list[str], prev_tree_size: int, new_leaf: bytes) -> list[str] | None:
        """Append new_leaf onto popcount(prev_tree_size) peaks returning popcount(prev_tree_size + 1) peaks (D18-DEC-3)."""
        if prev_tree_size < 0 or len(peaks) != prev_tree_size.bit_count():
            return None
        try:
            rem = [bytes.fromhex(pk) for pk in peaks]
        except ValueError:
            return None
        if any(len(b) != 32 for b in rem):
            return None
        cur = new_leaf
        bit = 0
        while (prev_tree_size >> bit) & 1:
            cur = sl.ckpt_node(rem.pop(), cur)
            bit += 1
        rem.append(cur)
        return [b.hex() for b in rem]

    def _verify_0x14_utxo_chain(
        self,
        seq: int,
        prev_op: dict[str, Any],
        prev_cp_sid: str | None,
        gen_op: dict[str, Any],
        chain: ChainView,
        ex_head: dict[str, Any] | None = None,
        *,
        _step_budget: list[int] | None = None,
        _verified_nodes: set[tuple[str, int, str]] | None = None,
        _enforce_prev_sid_on_head: bool = True,
    ) -> bool:
        """Iteratively walk confirmed 0x14 single-use-seal UTXO chain backwards along canonical non-P2A vout=1 to ex_head or genesis_seal_outpoint with memoized ancestry & Profile W (SPEC-05 §6, D18-B08, D18-DEC-4)."""
        failed_states: set[tuple[str, int]] = set()
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        gen_key = _outpoint_key(gen_op)
        stack: list[list[Any]] = [[prev_op, seq - 1, prev_cp_sid, frozenset(), None, 0]]

        def _memoize_stack() -> None:
            if _verified_nodes is not None:
                for fr in stack:
                    _verified_nodes.add((fr[0]["txid"], fr[1], gen_key))

        while stack:
            frame = stack[-1]
            cur_op, rem, exp_sid, path_txids, cands, next_idx = frame
            if cands is None:
                tid = cur_op["txid"]
                if _verified_nodes is not None and (tid, rem, gen_key) in _verified_nodes:
                    _memoize_stack()
                    return True
                if budget[0] <= 0:
                    return False
                budget[0] -= 1
                if rem < 1 or cur_op.get("vout") != 1:
                    stack.pop()
                    continue
                if (tid, rem) in failed_states or tid in path_txids:
                    stack.pop()
                    continue
                if ex_head is not None and (rem == ex_head["max_seq"] or tid == ex_head["checkpoint_txid"]):
                    ok_eh = False
                    ex_sid_chk = ex_head.get("checkpoint_state_id", ex_head["checkpoint_object_id"])
                    if (
                        not ex_head["terminal"]
                        and rem == ex_head["max_seq"]
                        and cur_op == ex_head.get("next_log_outpoint")
                        and (not _enforce_prev_sid_on_head or exp_sid is None or exp_sid == ex_sid_chk)
                    ):
                        p_out = chain.get_output(tid, cur_op["vout"])
                        exp_p_spk = sl.compile_script_policy(ex_head["next_log_policy"])[0].hex()
                        ok_eh = bool(p_out and p_out.get("script_pubkey_hex") == exp_p_spk)
                    if ok_eh:
                        _memoize_stack()
                        return True
                    failed_states.add((tid, rem))
                    stack.pop()
                    continue
                ptx = chain.get_tx(tid)
                if self._decode_opreturn_tx(ptx, chain=chain, expected_action="0x14") is None or not self._tx_satisfies_witness_w(ptx, chain):
                    failed_states.add((tid, rem))
                    stack.pop()
                    continue
                assert ptx is not None
                v1_out = chain.get_output(tid, 1)
                if v1_out is None or v1_out.get("script_pubkey_hex") == self._P2A_SPK_HEX:
                    failed_states.add((tid, rem))
                    stack.pop()
                    continue
                if rem == 1:
                    gen_out = chain.get_output(gen_op["txid"], gen_op["vout"])
                    gen_tx = chain.get_tx(gen_op["txid"])
                    ok_g = bool(
                        gen_tx is not None
                        and self._tx_satisfies_witness_w(gen_tx, chain)
                        and (
                            self._tx_spends_outpoint(ptx, gen_op)
                            or (gen_out is not None and gen_out.get("spent_by_txid") == tid)
                        )
                    )
                    if ok_g:
                        _memoize_stack()
                        return True
                    failed_states.add((tid, rem))
                    stack.pop()
                    continue
                cand_list: list[str] = []
                for inp in ptx.get("inputs", []):
                    if int(inp.get("prev_vout", -1)) != 1:
                        continue
                    cand_tid = inp.get("prev_txid")
                    cand_tx = chain.get_tx(cand_tid) if isinstance(cand_tid, str) else None
                    if isinstance(cand_tid, str) and self._decode_opreturn_tx(cand_tx, chain=chain, expected_action="0x14") is not None:
                        if cand_tid not in cand_list:
                            cand_list.append(cand_tid)
                if not cand_list:
                    for tx_k, tx_v in chain.raw.get("txs", {}).items():
                        if not isinstance(tx_v, dict) or self._decode_opreturn_tx(tx_v, chain=chain, expected_action="0x14") is None:
                            continue
                        ov1 = (tx_v.get("outputs") or {}).get("1")
                        if isinstance(ov1, dict) and ov1.get("spent_by_txid") == tid and tx_k not in cand_list:
                            cand_list.append(tx_k)
                frame[4] = cand_list
                frame[5] = 0
                cands = cand_list
                next_idx = 0
            if next_idx < len(cands):
                cand_tid = cands[next_idx]
                frame[5] = next_idx + 1
                stack.append([{"txid": cand_tid, "vout": 1}, rem - 1, None, path_txids | {cur_op["txid"]}, None, 0])
            else:
                failed_states.add((cur_op["txid"], rem))
                stack.pop()
        return False

    def verify_log_checkpoint(
        self,
        cp_env: dict[str, Any],
        cp_txid: str | None,
        chain: ChainView,
        *,
        prev_cp_env: dict[str, Any] | None = None,
        prev_cp_txid: str | None = None,
        genesis_seal: dict[str, Any] | None = None,
        predecessor_terminal_checkpoint: dict[str, Any] | None = None,
        predecessor_chain: list[dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
        required_depth: int | None = None,
        is_head: bool = True,
        origin_bundle: dict[str, Any] | None = None,
        expected_log_id: str | None = None,
        reorg_prev_checkpoint: dict[str, Any] | None = None,
        reorg_prev_checkpoint_txid: str | None = None,
        reorg_prev_checkpoints_proof: dict[str, Any] | None = None,
        _verified_pred_denials_root: str | None = None,
        _step_budget: list[int] | None = None,
        _verified_nodes: set[tuple[str, int, str]] | None = None,
    ) -> VerifierResult:
        """Verify a confirmed 0x14 seallink-log-checkpoint/1 (transitive checkpoint_state_id prev_checkpoint_id & C_i, reorg-skip equivocation guard, iterative UTXO walk)."""
        ok_w, w_res = self._verify_object_wire(cp_env, expected_type="seallink-log-checkpoint/1")
        if not ok_w:
            return VerifierResult("REFUSE", w_res)
        cp_env = w_res
        p = cp_env["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or p["network"] != self.pinned_network or p["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        log_id = p["log_id"]
        gen_op = p["genesis_seal_outpoint"]
        pred_lid_opt = p.get("predecessor_log_id")
        if journal is not None:
            jerr = self._check_journal(journal)
            if jerr:
                return VerifierResult("REFUSE", jerr)
            if journal.lookup_closure({"log_id": log_id, "role": p["role"], "subject_kind": "log"}) is not None:
                return VerifierResult("REFUSE", "LOG_COMPROMISED")
        cp_caddr = sl.content_addr(cp_env)
        cp_oid = sl.object_id(p)
        cp_state_id = sl.checkpoint_state_id(p)
        prev_op = p["prev_log_outpoint"]
        min_d = required_depth if required_depth is not None else self.operator_min_depth
        cp_tx, h_cp, prev_out, lay_err = self._verify_0x14_tx_layout_and_spend(
            cp_txid, cp_caddr, prev_op, chain, min_depth=min_d
        )
        if lay_err is not None:
            return VerifierResult("REFUSE", lay_err)
        assert cp_tx is not None and cp_txid is not None and h_cp is not None and prev_out is not None
        i_err = self.verify_issuer_role_at_height(p["issuer"], cp_env, p["role"], h_cp, chain, journal=journal, origin_bundle=origin_bundle)
        if i_err:
            return VerifierResult("REFUSE", i_err)
        if (p["batch_count"] == 0) != (p["batch_root"] == sl.EMPTY_BATCH_ROOT):
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        valid_pred_lids: set[str] = set()
        pred_cps_by_lid_out: dict[str, dict[str, Any]] = {}
        ex_head = journal.log_heads.get(log_id) if journal is not None else None
        if ex_head is not None and (
            ex_head.get("role") != p["role"]
            or ex_head.get("issuer_name") != p["issuer"]["name"]
            or ex_head.get("issuer_registration") != p["issuer"]["registration"]
        ):
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        pred_term_dr: str | None = None
        if pred_lid_opt is not None:
            if _verified_pred_denials_root is not None:
                pred_term_dr = _verified_pred_denials_root
            else:
                exp_first_dr = p["predecessor_terminal_denials_root"] if p["seq"] == 1 else None
                valid_pred_lids, pred_term_dr, pred_cps_by_lid_out, pred_err = self._authenticate_predecessor_chain(
                    pred_lid_opt,
                    gen_op,
                    p["role"],
                    p["issuer"],
                    chain,
                    predecessor_chain=predecessor_chain,
                    predecessor_terminal_checkpoint=predecessor_terminal_checkpoint,
                    journal=journal,
                    origin_bundle=origin_bundle,
                    expected_first_denials_root=exp_first_dr,
                    _step_budget=budget,
                    _verified_nodes=_verified_nodes,
                )
                if pred_err:
                    return VerifierResult("REFUSE", pred_err)
                assert pred_term_dr is not None
        elif predecessor_chain:
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        exp_lid = sl.compute_log_id(
            p["network"], p["genesis"], p["role"], p["issuer"]["name"], p["issuer"]["registration"], gen_op,
            predecessor_log_id=pred_lid_opt,
            predecessor_terminal_denials_root=pred_term_dr,
        )
        if log_id != exp_lid:
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        if expected_log_id is not None and expected_log_id not in ({log_id} | valid_pred_lids):
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        blocks_map = chain.raw.get("blocks")
        ex_bh = ex_head.get("block_hash") if ex_head is not None else None
        ex_head_orphaned = (
            ex_head is not None
            and isinstance(ex_bh, str)
            and not (
                isinstance(blocks_map, dict)
                and ex_bh in blocks_map
                and (ex_head.get("confirmed_height") is None or blocks_map[ex_bh] == ex_head["confirmed_height"])
            )
        )

        if p["seq"] == 1:
            gen_tx_1 = chain.get_tx(gen_op["txid"])
            if (
                prev_op != gen_op
                or p["checkpoints_root"] != sl.EMPTY_CHECKPOINTS_ROOT
                or p["cumulative_entries_count"] != p["batch_count"]
            ):
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
            if gen_tx_1 is None or not self._tx_satisfies_witness_w(gen_tx_1, chain):
                return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
            if genesis_seal is not None:
                gs_spk = sl.compile_script_policy(genesis_seal["script_policy"])[0]
                if prev_op != {"txid": genesis_seal["txid"], "vout": genesis_seal["vout"]} or prev_out.get("script_pubkey_hex") != gs_spk.hex():
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
            if pred_lid_opt is not None:
                # D18-B08: Strictly validate seq == 1 predecessor_terminal_denials_root AND denials_root against verified terminal predecessor!
                if pred_term_dr is None or p["predecessor_terminal_denials_root"] != pred_term_dr or p["denials_root"] != pred_term_dr:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        else:
            if prev_cp_env is not None:
                ok_p, p_res = self._verify_object_wire(prev_cp_env, expected_type="seallink-log-checkpoint/1")
                prev_ok = False
                if ok_p:
                    prev_cp_env = p_res
                    pp = prev_cp_env["payload"]
                    # L2-11: Check pp["terminal"] is False BEFORE indexing next_log_vout / next_log_policy!
                    if pp["terminal"] is False:
                        prev_sid = sl.checkpoint_state_id(pp)
                        prev_caddr = sl.content_addr(prev_cp_env)
                        prev_tx_ok = (
                            prev_cp_txid is None
                            or (
                                prev_op == {"txid": prev_cp_txid, "vout": pp["next_log_vout"]}
                                and prev_out.get("script_pubkey_hex") == sl.compile_script_policy(pp["next_log_policy"])[0].hex()
                                and self._decode_opreturn_tx(chain.get_tx(prev_cp_txid), chain=chain, expected_action="0x14", expected_commitment=prev_caddr) is not None
                            )
                        )
                        prev_ok = (
                            pp["log_id"] == log_id
                            and pp["role"] == p["role"]
                            and pp["seq"] + 1 == p["seq"]
                            and p["prev_checkpoint_id"] == prev_sid
                            and p["cumulative_entries_count"] == pp["cumulative_entries_count"] + p["batch_count"]
                            and prev_tx_ok
                            and (pp["seq"] != 1 or p["checkpoints_root"] == sl.ckpt_leaf(1, prev_sid).hex())
                        )
                if not prev_ok:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
            ex_state_id_chk = ex_head.get("checkpoint_state_id", ex_head.get("checkpoint_object_id")) if ex_head is not None else None
            # L2-08: Require cp_txid == ex_head["checkpoint_txid"] so decoy TX cannot bypass UTXO walk / vout-1 liveness!
            same_as_journal_head = (
                ex_head is not None
                and p["seq"] == ex_head["max_seq"]
                and cp_state_id == ex_state_id_chk
                and cp_txid == ex_head["checkpoint_txid"]
                and not ex_head_orphaned
            )
            if not same_as_journal_head:
                eff_ex_head = None if ex_head_orphaned else ex_head
                # D18-DEC-3(2): When advancing consecutively from persisted ex_head (seq == max_seq + 1), allow UTXO link check
                # to pass even if prev_checkpoint_id mismatches so the incremental check below persists LOG_COMPROMISED!
                is_consec_from_head = (
                    eff_ex_head is not None
                    and p["seq"] == eff_ex_head["max_seq"] + 1
                    and prev_op == eff_ex_head.get("next_log_outpoint")
                )
                if not self._verify_0x14_utxo_chain(
                    p["seq"], prev_op, p["prev_checkpoint_id"], gen_op, chain,
                    ex_head=eff_ex_head, _step_budget=budget, _verified_nodes=_verified_nodes,
                    _enforce_prev_sid_on_head=not is_consec_from_head,
                ):
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        def _check_vout1_liveness(exp_v1_pol: dict[str, Any]) -> bool:
            nxt_out = chain.get_output(cp_txid, 1)
            exp_nxt_spk = sl.compile_script_policy(exp_v1_pol)[0]
            if not nxt_out or nxt_out.get("script_pubkey_hex") != exp_nxt_spk.hex():
                return False
            if is_head:
                nxt_op = {"txid": cp_txid, "vout": 1}
                sp_tid = nxt_out.get("spent_by_txid")
                if not sp_tid:
                    for tk_o, tx_o in chain.raw.get("txs", {}).items():
                        if isinstance(tx_o, dict) and self._tx_spends_outpoint(tx_o, nxt_op):
                            sp_tid = tk_o
                            break
                if sp_tid:
                    stx_nxt = chain.get_tx(sp_tid)
                    stx_nxt_h = self._tx_confirmed_height(stx_nxt, chain)
                    is_maturing_0x14 = (
                        stx_nxt is not None
                        and self._decode_opreturn_tx(stx_nxt, chain=chain, require_confirmed=False, expected_action="0x14") is not None
                        and (
                            (stx_nxt_h is None and stx_nxt.get("confirmed_height") is None and bool(stx_nxt.get("in_mempool")))
                            or (stx_nxt_h is not None and chain.tip_height - stx_nxt_h + 1 < min_d)
                        )
                    )
                    if not is_maturing_0x14:
                        return False
                elif nxt_out.get("absent_from_utxo"):
                    return False
            return True

        if p["terminal"] is False:
            if not _check_vout1_liveness(p["next_log_policy"]):
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        elif "handover_next_policy" in p:
            if not _check_vout1_liveness(p["handover_next_policy"]):
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        else:
            outs_map = cp_tx.get("outputs")
            if isinstance(outs_map, dict):
                non_zero_keys = {k for k in outs_map if k != "0"}
                if non_zero_keys:
                    v1_eol = outs_map.get("1")
                    eol_p2a_ok = (
                        isinstance(v1_eol, dict)
                        and v1_eol.get("script_pubkey_hex") == self._P2A_SPK_HEX
                        and non_zero_keys <= {"1", "2"}
                    )
                    if not eol_p2a_ok:
                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        # D18-B08 & D18-DEC-3(2): Check FencedJournal equivocation & incremental peaks/counts on EVERY authenticated checkpoint (even when is_head=False)!
        computed_next_peaks: list[str] | None = None
        if journal is not None and ex_head is not None:
            ex_state_id = ex_head.get("checkpoint_state_id", ex_head.get("checkpoint_object_id"))
            if p["seq"] == ex_head["max_seq"] and cp_state_id != ex_state_id:
                _, jw_err = _record_closure_checked(
                    journal,
                    {"log_id": log_id, "role": p["role"], "subject_kind": "log"},
                    "LOG_COMPROMISED",
                    observed_at=chain.now,
                    observed_height=chain.tip_height,
                )
                if jw_err:
                    return VerifierResult("REFUSE", jw_err)
                return VerifierResult("REFUSE", "LOG_COMPROMISED")
            if not ex_head_orphaned and p["seq"] == ex_head["max_seq"] + 1:
                assert isinstance(ex_state_id, str)
                prev_sz = int(ex_head["max_seq"]) - 1
                new_leaf_b = sl.ckpt_leaf(int(ex_head["max_seq"]), ex_state_id)
                inc_fraud = p.get("prev_checkpoint_id") != ex_state_id
                ex_cum = ex_head.get("cumulative_entries_count")
                if ex_cum is not None and p["cumulative_entries_count"] != int(ex_cum) + p["batch_count"]:
                    inc_fraud = True
                ex_peaks = ex_head.get("checkpoints_peaks")
                if isinstance(ex_peaks, list) and len(ex_peaks) == prev_sz.bit_count():
                    nxt_pks = self._advance_rfc9162_peaks(ex_peaks, prev_sz, new_leaf_b)
                    exp_cr = sl.rfc9162_root_from_peaks(nxt_pks, prev_sz + 1) if nxt_pks is not None else None
                    if exp_cr is None or p["checkpoints_root"] != exp_cr:
                        inc_fraud = True
                    else:
                        computed_next_peaks = nxt_pks
                if inc_fraud:
                    _, jw_err = _record_closure_checked(
                        journal,
                        {"log_id": log_id, "role": p["role"], "subject_kind": "log"},
                        "LOG_COMPROMISED",
                        observed_at=chain.now,
                        observed_height=chain.tip_height,
                    )
                    if jw_err:
                        return VerifierResult("REFUSE", jw_err)
                    return VerifierResult("REFUSE", "LOG_COMPROMISED")

        if journal is not None and is_head:
            ex_state_id = ex_head.get("checkpoint_state_id", ex_head.get("checkpoint_object_id")) if ex_head is not None else None
            if ex_head is not None:
                if p["seq"] < ex_head["max_seq"]:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                # L2-12 / D17-B09: When ex_head was orphaned by a reorg and presenter jumps to seq > max_seq,
                # require the winning-fork checkpoint at seq == ex_head["max_seq"] + RFC 9162 proof and verify checkpoint_state_id!
                if ex_head_orphaned and p["seq"] > ex_head["max_seq"]:
                    ok_rp, rp_obj = (
                        self._verify_object_wire(reorg_prev_checkpoint, expected_type="seallink-log-checkpoint/1")
                        if (
                            reorg_prev_checkpoint is not None
                            and isinstance(reorg_prev_checkpoint_txid, str)
                            and isinstance(reorg_prev_checkpoints_proof, dict)
                        )
                        else (False, None)
                    )
                    if not ok_rp:
                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                    rp_p = rp_obj["payload"]
                    if rp_p["log_id"] != log_id or rp_p["role"] != p["role"] or rp_p["seq"] != ex_head["max_seq"]:
                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                    rp_res = self.verify_log_checkpoint(
                        rp_obj,
                        reorg_prev_checkpoint_txid,
                        chain,
                        journal=None,
                        required_depth=required_depth,
                        is_head=False,
                        predecessor_chain=predecessor_chain,
                        predecessor_terminal_checkpoint=predecessor_terminal_checkpoint,
                        origin_bundle=origin_bundle,
                        _verified_pred_denials_root=pred_term_dr,
                        _step_budget=budget,
                        _verified_nodes=_verified_nodes,
                    )
                    if rp_res.verdict != "ADMIT":
                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                    rp_sid = sl.checkpoint_state_id(rp_p)
                    rpr = reorg_prev_checkpoints_proof
                    if not (
                        rpr.get("leaf_index") == rp_p["seq"] - 1
                        and rpr.get("tree_size") == p["seq"] - 1
                        and sl.rfc9162_verify_inclusion(
                            sl.ckpt_leaf(rp_p["seq"], rp_sid),
                            rpr["leaf_index"],
                            rpr["tree_size"],
                            rpr.get("hashes", []),
                            p["checkpoints_root"],
                        )
                    ):
                        return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                    if rp_sid != ex_state_id:
                        _, jw_err = _record_closure_checked(
                            journal,
                            {"log_id": log_id, "role": p["role"], "subject_kind": "log"},
                            "LOG_COMPROMISED",
                            observed_at=chain.now,
                            observed_height=chain.tip_height,
                        )
                        if jw_err:
                            return VerifierResult("REFUSE", jw_err)
                        return VerifierResult("REFUSE", "LOG_COMPROMISED")
            need_persist = (
                ex_head is None
                or p["seq"] > ex_head["max_seq"]
                or (
                    p["seq"] == ex_head["max_seq"]
                    and cp_state_id == ex_state_id
                    and ex_head_orphaned
                    and (cp_txid != ex_head["checkpoint_txid"] or cp_tx.get("block_hash") != ex_head.get("block_hash"))
                )
            )
            if need_persist:
                assert isinstance(cp_tx.get("block_hash"), str) and len(cp_tx["block_hash"]) == 64
                if computed_next_peaks is not None:
                    persisted_peaks = computed_next_peaks
                elif p["seq"] == 1:
                    persisted_peaks = []
                elif ((p["seq"] - 1) & (p["seq"] - 2)) == 0:
                    persisted_peaks = [p["checkpoints_root"]]
                else:
                    persisted_peaks = []
                lh_body: dict[str, Any] = {
                    "block_hash": cp_tx["block_hash"],
                    "checkpoint_id": cp_caddr,
                    "checkpoint_object_id": cp_oid,
                    "checkpoint_state_id": cp_state_id,
                    "checkpoint_txid": cp_txid,
                    "checkpoints_peaks": persisted_peaks,
                    "checkpoints_root": p["checkpoints_root"],
                    "confirmed_height": h_cp,
                    "cumulative_entries_count": p["cumulative_entries_count"],
                    "denials_root": p["denials_root"],
                    "issuer_name": p["issuer"]["name"],
                    "issuer_registration": copy.deepcopy(p["issuer"]["registration"]),
                    "log_id": log_id,
                    "max_seq": p["seq"],
                    "role": p["role"],
                    "terminal": p["terminal"],
                }
                if pred_lid_opt is not None:
                    lh_body["predecessor_log_id"] = pred_lid_opt
                if p["terminal"] is False:
                    lh_body["next_log_outpoint"] = {"txid": cp_txid, "vout": 1}
                    lh_body["next_log_policy"] = p["next_log_policy"]
                elif "handover_next_policy" in p:
                    lh_body["handover_next_outpoint"] = {"txid": cp_txid, "vout": 1}
                    lh_body["handover_next_policy"] = p["handover_next_policy"]
                _, jw_err = _append_journal_checked(journal, "log-head", lh_body)
                if jw_err:
                    return VerifierResult("REFUSE", jw_err)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={
                "checkpoint_id": cp_caddr,
                "checkpoint_object_id": cp_oid,
                "checkpoint_state_id": cp_state_id,
                "confirmed_height": h_cp,
                "denials_root": p["denials_root"],
                "log_id": log_id,
                "pred_cps_by_lid": pred_cps_by_lid_out,
                "seq": p["seq"],
                "terminal": p["terminal"],
                "valid_log_ids": sorted({log_id} | valid_pred_lids),
            },
        )

    _CONCLUSIVE_FRAUD_SIG_ERRS = frozenset({
        "WIRE_SIGNATURE",
        "NAME_OWNER_MISMATCH",
        "NAME_ROLE_CHANGED",
        "NAME_WRITER_UNVERIFIED",
        "CRED_ISSUER_CLOSED",
        "NAME_NOT_FOUND",
        "NAME_VALUE_INVALID",
    })

    def verify_log_fraud(
        self,
        fraud_obj: dict[str, Any],
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
    ) -> VerifierResult:
        """Verify 3-mode seallink-log-fraud/1 (Modes 2/3/4: seal-bound _auth_cp, absent adjacency + genesis h_0, rec_b_raw_hex, Mode 4 post-terminal/prev_checkpoint_id) & record LOG_COMPROMISED."""
        ok_w, f_res = self._verify_object_wire(fraud_obj, expected_type="seallink-log-fraud/1")
        if not ok_w:
            return VerifierResult("REFUSE", f_res)
        cb_err = self._check_chain_binding(chain)
        if cb_err or f_res["network"] != self.pinned_network or f_res["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        jerr = self._check_journal(journal)
        if jerr:
            return VerifierResult("REFUSE", jerr)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        verified_0x14_nodes: set[tuple[str, int, str]] = set()
        log_id = f_res["log_id"]
        role = f_res["role"]
        mode = f_res["fraud_mode"]
        fraud_gen_op = f_res["genesis_seal_outpoint"]
        fraud_pred_lid = f_res.get("predecessor_log_id")
        pred_chain_f = f_res.get("predecessor_chain")
        target_issuer_cp = f_res["cp_next"] if mode == "invalid_checkpoint_chain" else f_res["cp_b"]

        valid_lids: set[str] = {log_id}
        pred_term_dr: str | None = None
        pred_cps_by_lid: dict[str, dict[str, Any]] = {}
        if fraud_pred_lid is not None:
            pred_lids_f, pred_term_dr, pred_cps_by_lid, p_err_f = self._authenticate_predecessor_chain(
                fraud_pred_lid,
                fraud_gen_op,
                role,
                target_issuer_cp["payload"]["issuer"],
                chain,
                predecessor_chain=pred_chain_f,
                journal=journal if pred_chain_f is None else None,
                origin_bundle=origin_bundle,
                _step_budget=budget,
                _verified_nodes=verified_0x14_nodes,
            )
            if p_err_f:
                return VerifierResult("REFUSE", p_err_f)
            assert pred_term_dr is not None
            valid_lids |= pred_lids_f
        elif pred_chain_f:
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        def _auth_cp(
            cp_e: dict[str, Any],
            txid: str | None,
            *,
            allow_predecessor: bool = False,
        ) -> tuple[int | None, str | None]:
            cp_p = cp_e["payload"]
            if cp_p["network"] != self.pinned_network or cp_p["genesis"] != self.pinned_genesis or cp_p["role"] != role:
                return None, "CHAIN_FRAME_INVALID"
            cp_gen_op: dict[str, Any]
            if cp_p["log_id"] == log_id:
                if (
                    cp_p["genesis_seal_outpoint"] != fraud_gen_op
                    or cp_p.get("predecessor_log_id") != fraud_pred_lid
                    or sl.compute_log_id(
                        cp_p["network"],
                        cp_p["genesis"],
                        role,
                        cp_p["issuer"]["name"],
                        cp_p["issuer"]["registration"],
                        fraud_gen_op,
                        predecessor_log_id=fraud_pred_lid,
                        predecessor_terminal_denials_root=pred_term_dr,
                    )
                    != log_id
                ):
                    return None, "CHAIN_FRAME_INVALID"
                cp_gen_op = fraud_gen_op
            elif allow_predecessor and cp_p["log_id"] in pred_cps_by_lid:
                pred_ent = pred_cps_by_lid[cp_p["log_id"]]
                pred_ent_p = pred_ent["payload"]
                pp_lid = pred_ent_p.get("predecessor_log_id")
                pp_dr = pred_cps_by_lid[pp_lid]["payload"]["denials_root"] if (pp_lid is not None and pp_lid in pred_cps_by_lid) else None
                if (
                    not _same_actor_reg(cp_p["issuer"], target_issuer_cp["payload"]["issuer"])
                    or ("genesis_seal_outpoint" in pred_ent_p and cp_p["genesis_seal_outpoint"] != pred_ent_p["genesis_seal_outpoint"])
                    or cp_p.get("predecessor_log_id") != pp_lid
                    or (pp_lid is not None and pp_dr is None)
                    or sl.compute_log_id(
                        cp_p["network"],
                        cp_p["genesis"],
                        role,
                        cp_p["issuer"]["name"],
                        cp_p["issuer"]["registration"],
                        cp_p["genesis_seal_outpoint"],
                        predecessor_log_id=pp_lid,
                        predecessor_terminal_denials_root=pp_dr,
                    )
                    != cp_p["log_id"]
                ):
                    return None, "CHAIN_FRAME_INVALID"
                cp_gen_op = cp_p["genesis_seal_outpoint"]
            else:
                return None, "CHAIN_FRAME_INVALID"
            prev_op_f = cp_p["prev_log_outpoint"]
            tx, h_c, _prev_out_f, lay_err_f = self._verify_0x14_tx_layout_and_spend(
                txid, sl.content_addr(cp_e), prev_op_f, chain, min_depth=self.operator_min_depth
            )
            if lay_err_f is not None:
                return None, lay_err_f
            assert tx is not None and h_c is not None
            if cp_p["seq"] == 1:
                gen_tx_f = chain.get_tx(cp_gen_op["txid"])
                if prev_op_f != cp_gen_op:
                    return None, "CHAIN_FRAME_INVALID"
                if gen_tx_f is None or not self._tx_satisfies_witness_w(gen_tx_f, chain):
                    return None, "CHAIN_TX_CONSTRUCTION"
            else:
                if not self._verify_0x14_utxo_chain(
                    cp_p["seq"], prev_op_f, None, cp_gen_op, chain,
                    ex_head=None, _step_budget=budget, _verified_nodes=verified_0x14_nodes,
                ):
                    return None, "CHAIN_FRAME_INVALID"
            i_e = self.verify_issuer_role_at_height(cp_p["issuer"], cp_e, role, h_c, chain, journal=None, origin_bundle=origin_bundle)
            return (None, i_e) if i_e else (h_c, None)

        def _extract_rec_b(exp_smt_val: str) -> tuple[str, dict[str, Any] | None]:
            """Resolve rec_b OR rec_b_raw_hex (L2-15) against SMT leaf value.
            Returns ('malformed_fraud', None) when a raw preimage matches exp_smt_val but fails LogStateRecord wire/schema/key checks."""
            if "rec_b_raw_hex" in f_res:
                raw_hex = f_res["rec_b_raw_hex"]
                if not isinstance(raw_hex, str):
                    return "mismatch", None
                try:
                    raw_b = bytes.fromhex(raw_hex)
                except ValueError:
                    return "mismatch", None
                if sl.sha256(raw_b).hex() != exp_smt_val:
                    return "mismatch", None
                ok_rw, rw_res = self._verify_object_wire(raw_b)
                if not ok_rw or not isinstance(rw_res, dict) or rw_res.get("payload", {}).get("type") not in ("seallink-log-revocation/1", "seallink-log-reinstatement/1"):
                    return "malformed_fraud", None
                return "valid_record", rw_res
            rec_b_d = f_res.get("rec_b")
            if isinstance(rec_b_d, dict) and sl.content_addr(rec_b_d) == exp_smt_val:
                return "valid_record", rec_b_d
            return "mismatch", None

        def _check_rec_sig_window(
            rec_env: dict[str, Any],
            h_lo_incl: int | None,
            h_hi_incl: int,
        ) -> tuple[bool, str | None]:
            """Return (is_conclusively_fraudulent, non_conclusive_err) across queued-rotation window [h_lo_incl, h_hi_incl] (SPEC-05 §6)."""
            rp_loc = rec_env["payload"]
            cand_hs: set[int] = {h_hi_incl}
            if h_lo_incl is not None:
                win = range(h_lo_incl, h_hi_incl + 1)
                if h_lo_incl in win:
                    cand_hs.add(h_lo_incl)
                    iss_nrec = chain.get_name_for_registration(rp_loc["issuer"]["name"], rp_loc["issuer"]["registration"], historical=True)
                    if isinstance(iss_nrec, dict):
                        for u_it in iss_nrec.get("updates", []):
                            uh_it = u_it.get("confirmed_height")
                            if uh_it is not None and int(uh_it) in win:
                                cand_hs.add(int(uh_it))
            first_non_conclusive: str | None = None
            for h_cand in sorted(cand_hs):
                err_c = self.verify_issuer_role_at_height(
                    rp_loc["issuer"], rec_env, role, h_cand, chain, journal=None, origin_bundle=origin_bundle
                )
                if err_c is None:
                    return False, None  # Valid under an active policy in the queued-rotation window -> NOT fraud!
                if err_c not in self._CONCLUSIVE_FRAUD_SIG_ERRS and first_non_conclusive is None:
                    first_non_conclusive = err_c
            if first_non_conclusive is not None:
                return False, first_non_conclusive
            return True, None

        def _resolve_rec_b_height(
            rec_b: dict[str, Any],
            rbp: dict[str, Any],
            inc_b: Any,
            *,
            cp_a_lid: str,
            seq_a: int,
            seq_b: int,
            h_b: int,
            allow_eq_seq_a: bool,
        ) -> tuple[int | None, str | None, int | None]:
            if inc_b is not None:
                inc_b_lid = inc_b.get("checkpoint", {}).get("payload", {}).get("log_id") if isinstance(inc_b, dict) else None
                if inc_b_lid != log_id:
                    return None, "CHAIN_FRAME_INVALID", None
                h_ib, err_ib, seq_ib = self._verify_state_record_inclusion_height(
                    rec_b, rbp["type"], inc_b, log_id, role, cp_b["payload"]["issuer"], cp_b, chain,
                    journal=None, valid_log_ids=valid_lids, predecessor_chain=pred_chain_f,
                    origin_bundle=origin_bundle, _step_budget=budget, _verified_nodes=verified_0x14_nodes,
                )
                if err_ib or h_ib is None or seq_ib is None:
                    return None, "CHAIN_FRAME_INVALID", None
                lo_ok = True if cp_a_lid != log_id else (seq_ib >= seq_a if allow_eq_seq_a else seq_ib > seq_a)
                if not (lo_ok and seq_ib <= seq_b):
                    return None, "CHAIN_FRAME_INVALID", None
                return h_ib, None, seq_ib
            if cp_a_lid == log_id and (seq_b <= seq_a + 1 if allow_eq_seq_a else seq_b == seq_a + 1):
                return h_b, None, seq_b
            return None, None, None

        def _target_sid(cp_or_jh: dict[str, Any]) -> str:
            if cp_or_jh.get("_journal_head"):
                return cp_or_jh["_checkpoint_state_id"]
            return sl.checkpoint_state_id(cp_or_jh["payload"])

        if mode == "revocation_omission":
            cp_a, cp_b = f_res["cp_a"], f_res["cp_b"]
            h_a, e_a = _auth_cp(cp_a, f_res["cp_a_txid"], allow_predecessor=True)
            if e_a:
                return VerifierResult("REFUSE", e_a)
            assert h_a is not None
            h_b, e_b = _auth_cp(cp_b, f_res["cp_b_txid"])
            if e_b:
                return VerifierResult("REFUSE", e_b)
            assert h_b is not None
            rev = f_res["revocation"]
            rp = rev["payload"]
            r_err = self.verify_issuer_role_at_height(rp["issuer"], rev, role, h_a, chain, journal=None, origin_bundle=origin_bundle)
            if r_err:
                return VerifierResult("REFUSE", r_err)
            bp = f_res["batch_proof"]
            exp_leaf = sl.log_entry_digest(0x02, sl.content_addr(rev))
            cp_a_lid = cp_a["payload"]["log_id"]
            seq_a, seq_b = cp_a["payload"]["seq"], cp_b["payload"]["seq"]
            cp_a_sid = sl.checkpoint_state_id(cp_a["payload"])
            anchor_target = cp_b if cp_a_lid == log_id else pred_cps_by_lid[cp_a_lid]
            at_p = anchor_target["payload"]
            at_sid = _target_sid(anchor_target)
            cpr = f_res.get("checkpoints_proof")
            link_ok = (
                (at_p["seq"] == seq_a and "checkpoints_proof" not in f_res and cp_a_sid == at_sid)
                or (
                    isinstance(cpr, dict)
                    and cpr["leaf_index"] == seq_a - 1
                    and cpr["tree_size"] == at_p["seq"] - 1
                    and sl.rfc9162_verify_inclusion(sl.ckpt_leaf(seq_a, cp_a_sid), cpr["leaf_index"], cpr["tree_size"], cpr["hashes"], at_p["checkpoints_root"])
                )
            )
            sp = f_res["smt_proof"]
            smt_omitted = False
            if sp["state"] == "absent":
                smt_omitted = "rec_b" not in f_res and "rec_b_raw_hex" not in f_res
            else:
                rb_kind, rec_b = _extract_rec_b(sp["value"])
                if rb_kind == "malformed_fraud":
                    smt_omitted = True
                elif rb_kind == "valid_record" and rec_b is not None:
                    rbp = rec_b["payload"]
                    rb_domain_ok = (
                        rbp["network"] == self.pinned_network
                        and rbp["genesis"] == self.pinned_genesis
                        and rbp["role"] == role
                        and rbp["log_id"] in valid_lids
                        and rbp["denial_key"] == rp["denial_key"]
                        and _same_actor_reg(rbp["issuer"], rp["issuer"])
                    )
                    # L2-09: Distinct state records for the same denial_key can NEVER share state_seq (<=)!
                    if not rb_domain_ok or (sl.content_addr(rec_b) != sl.content_addr(rev) and rbp["state_seq"] <= rp["state_seq"]):
                        smt_omitted = True
                    elif sl.content_addr(rec_b) != sl.content_addr(rev):
                        # Validate rec_b authenticity when state_seq > rev.state_seq; invalid/forged rec_b proves Mode 2 fraud!
                        h_rb_hi2, err_rb2, _ = _resolve_rec_b_height(
                            rec_b, rbp, f_res.get("rec_b_inclusion"),
                            cp_a_lid=cp_a_lid, seq_a=seq_a, seq_b=seq_b, h_b=h_b, allow_eq_seq_a=True,
                        )
                        if err_rb2 is not None:
                            return VerifierResult("REFUSE", err_rb2)
                        if h_rb_hi2 is not None:
                            is_bad2, nc_err2 = _check_rec_sig_window(rec_b, h_a, h_rb_hi2)
                            if nc_err2 is not None:
                                return VerifierResult("REFUSE", nc_err2)
                            smt_omitted = is_bad2
            om_ok = (
                rp["network"] == self.pinned_network
                and rp["genesis"] == self.pinned_genesis
                and rp["role"] == role
                and rp["log_id"] == cp_a_lid
                and _same_actor_reg(rp["issuer"], cp_a["payload"]["issuer"])
                and bp["root"] == cp_a["payload"]["batch_root"]
                and bp["leaf_digest"] == exp_leaf
                and sl.verify_merkle_proof(bp)
                and link_ok
                and sp["root"] == cp_b["payload"]["denials_root"]
                and sp["key_str"] == rp["denial_key"]
                and sl.smt_verify_proof(sp)
                and smt_omitted
            )
            if not om_ok:
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        elif mode == "illegal_reversion":
            cp_b = f_res["cp_b"]
            h_b, e_b = _auth_cp(cp_b, f_res["cp_b_txid"])
            if e_b:
                return VerifierResult("REFUSE", e_b)
            assert h_b is not None
            seq_b = cp_b["payload"]["seq"]
            spb = f_res["smt_proof_b"]
            rev_ok = False
            if "cp_a" not in f_res:
                # Genesis seq == 1 illegal initial SMT slot (starting from SMT_EMPTY_ROOT)
                if (
                    seq_b == 1
                    and "predecessor_log_id" not in cp_b["payload"]
                    and spb["root"] == cp_b["payload"]["denials_root"]
                    and spb["state"] == "included"
                    and sl.smt_verify_proof(spb)
                ):
                    rb_kind_g, rec_b = _extract_rec_b(spb["value"])
                    if rb_kind_g == "malformed_fraud":
                        rev_ok = True
                    elif rb_kind_g == "valid_record" and rec_b is not None:
                        rbp = rec_b["payload"]
                        struct_bad_g = (
                            rbp["network"] != self.pinned_network
                            or rbp["genesis"] != self.pinned_genesis
                            or rbp["role"] != role
                            or rbp["log_id"] not in valid_lids
                            or rbp["denial_key"] != spb["key_str"]
                            or not _same_actor_reg(rbp["issuer"], cp_b["payload"]["issuer"])
                            or rbp["type"] != "seallink-log-revocation/1"
                            or rbp["state_seq"] != 1
                        )
                        if struct_bad_g:
                            rev_ok = True
                        else:
                            # L2-10: Derive h_0 from the FIRST owner-authored confirmed update so queued rotation in [h_0, h_b] is honored!
                            iss_nrec_g = chain.get_name_for_registration(
                                cp_b["payload"]["issuer"]["name"], cp_b["payload"]["issuer"]["registration"], historical=True
                            )
                            assert isinstance(iss_nrec_g, dict)
                            h_0_g: int | None = None
                            upds_g = iss_nrec_g.get("updates", [])
                            for idx_g, u_g in enumerate(upds_g):
                                if u_g.get("confirmed_height") is None:
                                    continue
                                if idx_g == 0:
                                    if not u_g.get("firstupdate_self_funded", False):
                                        continue
                                else:
                                    if not self._is_owner_authored_update(u_g, upds_g[idx_g - 1]):
                                        continue
                                    try:
                                        if sl.compile_script_policy(u_g["owner_policy"])[0] != sl.compile_script_policy(upds_g[idx_g - 1]["owner_policy"])[0]:
                                            continue
                                    except (ValueError, KeyError, TypeError):
                                        continue
                                h_0_g = int(u_g["confirmed_height"])
                                break
                            assert h_0_g is not None and h_0_g <= h_b
                            is_bad_g, nc_err_g = _check_rec_sig_window(rec_b, h_0_g, h_b)
                            if nc_err_g is not None:
                                return VerifierResult("REFUSE", nc_err_g)
                            rev_ok = is_bad_g
            else:
                cp_a = f_res["cp_a"]
                h_a, e_a = _auth_cp(cp_a, f_res["cp_a_txid"], allow_predecessor=True)
                if e_a:
                    return VerifierResult("REFUSE", e_a)
                assert h_a is not None
                cp_a_lid = cp_a["payload"]["log_id"]
                seq_a = cp_a["payload"]["seq"]
                cp_a_sid = sl.checkpoint_state_id(cp_a["payload"])
                cpr = f_res.get("checkpoints_proof")
                if cp_a_lid == log_id:
                    anc_link_ok = (
                        isinstance(cpr, dict)
                        and cpr["leaf_index"] == seq_a - 1
                        and cpr["tree_size"] == seq_b - 1
                        and sl.rfc9162_verify_inclusion(sl.ckpt_leaf(seq_a, cp_a_sid), cpr["leaf_index"], cpr["tree_size"], cpr["hashes"], cp_b["payload"]["checkpoints_root"])
                    )
                else:
                    at_ir = pred_cps_by_lid[cp_a_lid]
                    at_ir_p = at_ir["payload"]
                    at_ir_sid = _target_sid(at_ir)
                    anc_link_ok = (
                        (at_ir_p["seq"] == seq_a and "checkpoints_proof" not in f_res and cp_a_sid == at_ir_sid)
                        or (
                            isinstance(cpr, dict)
                            and cpr["leaf_index"] == seq_a - 1
                            and cpr["tree_size"] == at_ir_p["seq"] - 1
                            and sl.rfc9162_verify_inclusion(sl.ckpt_leaf(seq_a, cp_a_sid), cpr["leaf_index"], cpr["tree_size"], cpr["hashes"], at_ir_p["checkpoints_root"])
                        )
                    )
                spa = f_res["smt_proof_a"]
                if spa["state"] == "absent":
                    # Absent-slot -> illegal initial record in cp_b (SPEC-05 §6 Mode 3, D17-B06 / L2-02)
                    if (
                        anc_link_ok
                        and "rec_a" not in f_res
                        and spa["root"] == cp_a["payload"]["denials_root"]
                        and sl.smt_verify_proof(spa)
                        and spb["root"] == cp_b["payload"]["denials_root"]
                        and spb["key_str"] == spa["key_str"]
                        and spb["state"] == "included"
                        and sl.smt_verify_proof(spb)
                    ):
                        rb_kind_abs, rec_b = _extract_rec_b(spb["value"])
                        if rb_kind_abs == "malformed_fraud":
                            rev_ok = True
                        elif rb_kind_abs == "valid_record" and rec_b is not None:
                            rbp = rec_b["payload"]
                            h_rb_hi, err_rba, seq_ib_abs = _resolve_rec_b_height(
                                rec_b, rbp, f_res.get("rec_b_inclusion"),
                                cp_a_lid=cp_a_lid, seq_a=seq_a, seq_b=seq_b, h_b=h_b, allow_eq_seq_a=False,
                            )
                            if err_rba is not None:
                                return VerifierResult("REFUSE", err_rba)
                            # D17-B06 / D18-M04: Initial-entry type/state_seq==1 invariant holds when cp_b OR rec_b_inclusion is immediately adjacent (seq == seq_a + 1)!
                            is_adjacent_same_log = cp_a_lid == log_id and (seq_b == seq_a + 1 or seq_ib_abs == seq_a + 1)
                            struct_bad_abs = (
                                rbp["network"] != self.pinned_network
                                or rbp["genesis"] != self.pinned_genesis
                                or rbp["role"] != role
                                or rbp["log_id"] not in valid_lids
                                or rbp["denial_key"] != spa["key_str"]
                                or not _same_actor_reg(rbp["issuer"], cp_a["payload"]["issuer"])
                                or (
                                    is_adjacent_same_log
                                    and (rbp["type"] != "seallink-log-revocation/1" or rbp["state_seq"] != 1)
                                )
                            )
                            if struct_bad_abs:
                                rev_ok = True
                            elif h_rb_hi is not None:
                                is_bad_abs, nc_err_abs = _check_rec_sig_window(rec_b, h_a, h_rb_hi)
                                if nc_err_abs is not None:
                                    return VerifierResult("REFUSE", nc_err_abs)
                                rev_ok = is_bad_abs
                else:
                    rec_a = f_res.get("rec_a")
                    if isinstance(rec_a, dict):
                        rap = rec_a["payload"]
                        rec_a_ca = sl.content_addr(rec_a)
                        base_ok = (
                            anc_link_ok
                            and rap["network"] == self.pinned_network
                            and rap["genesis"] == self.pinned_genesis
                            and rap["role"] == role
                            and rap["log_id"] in valid_lids
                            and _same_actor_reg(rap["issuer"], cp_a["payload"]["issuer"])
                            and spa["root"] == cp_a["payload"]["denials_root"]
                            and spa["key_str"] == rap["denial_key"]
                            and spa["value"] == rec_a_ca
                            and sl.smt_verify_proof(spa)
                            and spb["root"] == cp_b["payload"]["denials_root"]
                            and spb["key_str"] == rap["denial_key"]
                            and sl.smt_verify_proof(spb)
                        )
                        if base_ok:
                            if spb["state"] == "absent":
                                rev_ok = "rec_b" not in f_res and "rec_b_raw_hex" not in f_res
                            else:
                                rb_kind_inc, rec_b = _extract_rec_b(spb["value"])
                                if rb_kind_inc == "malformed_fraud":
                                    rev_ok = True
                                elif rb_kind_inc == "valid_record" and rec_b is not None:
                                    rec_b_ca = sl.content_addr(rec_b)
                                    if rec_b_ca != rec_a_ca:
                                        rbp = rec_b["payload"]
                                        h_rb_chk, err_rbp, _ = _resolve_rec_b_height(
                                            rec_b, rbp, f_res.get("rec_b_inclusion"),
                                            cp_a_lid=cp_a_lid, seq_a=seq_a, seq_b=seq_b, h_b=h_b, allow_eq_seq_a=False,
                                        )
                                        if err_rbp is not None:
                                            return VerifierResult("REFUSE", err_rbp)
                                        struct_bad = (
                                            rbp["network"] != self.pinned_network
                                            or rbp["genesis"] != self.pinned_genesis
                                            or rbp["role"] != role
                                            or rbp["log_id"] not in valid_lids
                                            or rbp["denial_key"] != rap["denial_key"]
                                            or not _same_actor_reg(rbp["issuer"], rap["issuer"])
                                        )
                                        rollback = rbp["state_seq"] <= rap["state_seq"]
                                        broken_adj = rbp["state_seq"] == rap["state_seq"] + 1 and rbp.get("prev_record_id") != rec_a_ca
                                        sig_bad = False
                                        if not (struct_bad or rollback or broken_adj) and h_rb_chk is not None:
                                            sig_bad, nc_err = _check_rec_sig_window(rec_b, h_a, h_rb_chk)
                                            if nc_err is not None:
                                                return VerifierResult("REFUSE", nc_err)
                                        rev_ok = struct_bad or sig_bad or rollback or broken_adj
            if not rev_ok:
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        else:  # "invalid_checkpoint_chain"
            cp_next = f_res["cp_next"]
            _, e_n = _auth_cp(cp_next, f_res["cp_next_txid"])
            if e_n:
                return VerifierResult("REFUSE", e_n)
            np_c = cp_next["payload"]
            if np_c["seq"] == 1:
                bad_1 = "cp_prev" not in f_res and (
                    np_c["checkpoints_root"] != sl.EMPTY_CHECKPOINTS_ROOT
                    or np_c["cumulative_entries_count"] != np_c["batch_count"]
                    or (
                        "predecessor_log_id" in np_c
                        and (
                            np_c["predecessor_terminal_denials_root"] != pred_term_dr
                            or np_c["denials_root"] != np_c["predecessor_terminal_denials_root"]
                        )
                    )
                )
                if not bad_1:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
            else:
                if "cp_prev" not in f_res:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                cp_prev = f_res["cp_prev"]
                cp_prev_txid = f_res["cp_prev_txid"]
                _, e_p = _auth_cp(cp_prev, cp_prev_txid)
                if e_p:
                    return VerifierResult("REFUSE", e_p)
                pp_c = cp_prev["payload"]
                # D17-B07 / L2-03: Bind cp_prev strictly via on-chain spend of (cp_prev_txid, 1) (already verified in _auth_cp!)
                if np_c["prev_log_outpoint"] != {"txid": cp_prev_txid, "vout": 1}:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
                prev_sid = sl.checkpoint_state_id(pp_c)
                k = np_c["seq"]
                # Post-terminal continuation or forged prev_checkpoint_id are unconditional Mode 4 fraud! (D18-M14: removed unreachable pp_c["seq"] != k - 1 branch)
                if pp_c["terminal"] is True or np_c.get("prev_checkpoint_id") != prev_sid:
                    chain_proven = True
                else:
                    peaks = f_res.get("peaks")
                    chain_proven = (
                        isinstance(peaks, list)
                        and sl.rfc9162_root_from_peaks(peaks, k - 2) == pp_c["checkpoints_root"]
                        and (
                            np_c["checkpoints_root"] != sl.rfc9162_append_leaf_to_peaks(peaks, k - 2, sl.ckpt_leaf(k - 1, prev_sid))
                            or np_c["cumulative_entries_count"] != pp_c["cumulative_entries_count"] + np_c["batch_count"]
                        )
                    )
                if not chain_proven:
                    return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        # Unified 100% CLOSE across all 3 modes upon proven fraud!
        if journal is not None:
            _, jw_err = _record_closure_checked(
                journal,
                {"log_id": log_id, "role": role, "subject_kind": "log"},
                "LOG_COMPROMISED",
                observed_at=chain.now,
                observed_height=chain.tip_height,
            )
            if jw_err:
                return VerifierResult("REFUSE", jw_err)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={"closure_cause": "LOG_COMPROMISED", "fraud_mode": mode, "fraud_proven": True, "log_id": log_id},
        )

    def _verify_log_tracked_item(
        self,
        item_env: dict[str, Any],
        log_id: str,
        role: str,
        issuer_pin: dict[str, Any],
        denial_key: str,
        log_ctx: dict[str, Any] | None,
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        allow_reinstatement: bool = True,
        proof_err: str = "CHAIN_FRAME_INVALID",
        revoked_err: str = "LOG_ENTRY_REVOKED",
        heartbeat_max_blocks: int | None = None,
        heartbeat_err: str = "CRED_WINDOW_CLOSED",
        expected_log_id: str | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
    ) -> tuple[bool, str | None, dict[str, Any]]:
        """Verify inclusion & SMT non-revocation of a log_tracked credential/release/notary act inside a 0x14 log (single-pass predecessor walk; returns item_height & head_height)."""
        if journal is not None:
            jerr = self._check_journal(journal)
            if jerr:
                return False, jerr, {}
            if journal.lookup_closure({"log_id": log_id, "role": role, "subject_kind": "log"}) is not None:
                return False, "LOG_COMPROMISED", {}
        if not isinstance(log_ctx, dict):
            return False, proof_err, {}
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        verified_0x14_nodes: set[tuple[str, int, str]] = set()
        cp = log_ctx.get("checkpoint")
        cp_txid = log_ctx.get("checkpoint_txid")
        bp = log_ctx.get("batch_proof")
        sp = log_ctx.get("smt_proof")
        pred_chain = log_ctx.get("predecessor_chain")
        pred_term = log_ctx.get("predecessor_terminal_checkpoint")
        reorg_prev_cp = log_ctx.get("reorg_prev_checkpoint")
        reorg_prev_txid = log_ctx.get("reorg_prev_checkpoint_txid")
        reorg_prev_cpr = log_ctx.get("reorg_prev_checkpoints_proof")
        if not isinstance(cp, dict) or not isinstance(cp_txid, str) or not isinstance(bp, dict) or not isinstance(sp, dict):
            return False, proof_err, {}
        head_cp = log_ctx.get("head_checkpoint", cp)
        head_cp_txid = log_ctx.get("head_checkpoint_txid", cp_txid)
        is_cp_head = head_cp is cp and head_cp_txid == cp_txid
        _PROP_CP_ERRS = (
            "LOG_COMPROMISED",
            "CHAIN_DEPTH_INSUFFICIENT",
            "CHAIN_TX_CONSTRUCTION",
            "CRED_ISSUER_CLOSED",
            "CHAIN_MISMATCH",
            "JOURNAL_LOST",
            "JOURNAL_FENCED",
            "ORIGIN_STATUS_INCOMPLETE",
            "ORIGIN_BINDING_INVALID",
        )
        if is_cp_head:
            c_res = self.verify_log_checkpoint(
                cp, cp_txid, chain, journal=journal, is_head=True,
                predecessor_chain=pred_chain, predecessor_terminal_checkpoint=pred_term, origin_bundle=origin_bundle,
                expected_log_id=expected_log_id,
                reorg_prev_checkpoint=reorg_prev_cp,
                reorg_prev_checkpoint_txid=reorg_prev_txid,
                reorg_prev_checkpoints_proof=reorg_prev_cpr,
                _step_budget=budget,
                _verified_nodes=verified_0x14_nodes,
            )
            if c_res.verdict != "ADMIT":
                return False, c_res.refusal_code if c_res.refusal_code in _PROP_CP_ERRS else proof_err, {}
            cp_p = cp["payload"]
            if cp_p["log_id"] != log_id or cp_p["role"] != role or not _same_actor_reg(cp_p["issuer"], issuer_pin):
                return False, proof_err, {}
            exp_leaf = sl.log_entry_digest(0x01, sl.content_addr(item_env))
            if bp.get("root") != cp_p["batch_root"] or bp.get("leaf_digest") != exp_leaf or not sl.verify_merkle_proof(bp):
                return False, proof_err, {}
            h_cp = int(c_res.details["confirmed_height"])
            i_err = self.verify_issuer_role_at_height(issuer_pin, item_env, role, h_cp, chain, journal=journal, origin_bundle=origin_bundle)
            if i_err:
                return False, i_err, {}
            h_head = h_cp
            valid_lids: set[str] = set(c_res.details.get("valid_log_ids", [log_id]))
            if expected_log_id is not None and expected_log_id not in valid_lids:
                return False, proof_err, {}
        else:
            # Verify head_cp FIRST (walking predecessor_chain ONCE!) then anchor cp against authenticated head/predecessor
            prev_hint_env = (
                cp
                if isinstance(head_cp, dict)
                and isinstance(head_cp.get("payload"), dict)
                and isinstance(cp.get("payload"), dict)
                and head_cp["payload"].get("log_id") == log_id
                and cp["payload"].get("log_id") == log_id
                and head_cp["payload"].get("seq") == cp["payload"].get("seq", -1) + 1
                else None
            )
            prev_hint_txid = cp_txid if prev_hint_env is not None else None
            hc_res = self.verify_log_checkpoint(
                head_cp, head_cp_txid, chain, prev_cp_env=prev_hint_env, prev_cp_txid=prev_hint_txid,
                journal=journal, predecessor_chain=pred_chain, predecessor_terminal_checkpoint=pred_term, origin_bundle=origin_bundle,
                expected_log_id=expected_log_id,
                reorg_prev_checkpoint=reorg_prev_cp,
                reorg_prev_checkpoint_txid=reorg_prev_txid,
                reorg_prev_checkpoints_proof=reorg_prev_cpr,
                _step_budget=budget,
                _verified_nodes=verified_0x14_nodes,
            )
            if hc_res.verdict != "ADMIT":
                return False, hc_res.refusal_code if hc_res.refusal_code in _PROP_CP_ERRS else proof_err, {}
            hp = head_cp["payload"]
            valid_lids = set(hc_res.details.get("valid_log_ids", [hp["log_id"]]))
            if expected_log_id is not None and expected_log_id not in valid_lids:
                return False, proof_err, {}
            if log_id not in valid_lids or hp["role"] != role or not _same_actor_reg(hp["issuer"], issuer_pin):
                return False, proof_err, {}
            pred_cps_map: dict[str, dict[str, Any]] = hc_res.details.get("pred_cps_by_lid") or {}
            # Find already-authenticated predecessor_terminal_denials_root for cp (so cp does NOT re-walk predecessor_chain!)
            cp_preverified_dr: str | None = None
            cp_pred_lid_h = cp.get("payload", {}).get("predecessor_log_id") if isinstance(cp.get("payload"), dict) else None
            if cp_pred_lid_h is not None:
                if cp_pred_lid_h in pred_cps_map:
                    cp_preverified_dr = pred_cps_map[cp_pred_lid_h]["payload"]["denials_root"]
                elif journal is not None and cp_pred_lid_h in journal.log_heads:
                    cp_preverified_dr = journal.log_heads[cp_pred_lid_h]["denials_root"]
            c_res = self.verify_log_checkpoint(
                cp, cp_txid, chain, journal=journal, is_head=False,
                origin_bundle=origin_bundle, _verified_pred_denials_root=cp_preverified_dr,
                _step_budget=budget, _verified_nodes=verified_0x14_nodes,
            )
            if c_res.verdict != "ADMIT":
                return False, c_res.refusal_code if c_res.refusal_code in _PROP_CP_ERRS else proof_err, {}
            cp_p = cp["payload"]
            if cp_p["log_id"] != log_id or cp_p["role"] != role or not _same_actor_reg(cp_p["issuer"], issuer_pin):
                return False, proof_err, {}
            exp_leaf = sl.log_entry_digest(0x01, sl.content_addr(item_env))
            if bp.get("root") != cp_p["batch_root"] or bp.get("leaf_digest") != exp_leaf or not sl.verify_merkle_proof(bp):
                return False, proof_err, {}
            h_cp = int(c_res.details["confirmed_height"])
            i_err = self.verify_issuer_role_at_height(issuer_pin, item_env, role, h_cp, chain, journal=journal, origin_bundle=origin_bundle)
            if i_err:
                return False, i_err, {}
            anchor_target_cp: dict[str, Any] | None = None
            if hp["log_id"] == log_id:
                anchor_target_cp = head_cp
            elif log_id in pred_cps_map:
                anchor_target_cp = pred_cps_map[log_id]
            elif journal is not None and log_id in journal.log_heads:
                jh = journal.log_heads[log_id]
                anchor_target_cp = {
                    "_journal_head": True,
                    "payload": {"checkpoints_root": jh["checkpoints_root"], "seq": jh["max_seq"]},
                    "_checkpoint_object_id": jh["checkpoint_object_id"],
                    "_checkpoint_state_id": jh.get("checkpoint_state_id", jh["checkpoint_object_id"]),
                }
            if anchor_target_cp is None:
                return False, proof_err, {}
            atp = anchor_target_cp["payload"]
            atp_sid = anchor_target_cp["_checkpoint_state_id"] if anchor_target_cp.get("_journal_head") else sl.checkpoint_state_id(atp)
            cp_sid = sl.checkpoint_state_id(cp_p)
            if atp["seq"] == cp_p["seq"]:
                if atp_sid != cp_sid:
                    return False, proof_err, {}
            else:
                cpr = log_ctx.get("checkpoints_proof")
                if (
                    not isinstance(cpr, dict)
                    or cpr.get("leaf_index") != cp_p["seq"] - 1
                    or cpr.get("tree_size") != atp["seq"] - 1
                    or not sl.rfc9162_verify_inclusion(sl.ckpt_leaf(cp_p["seq"], cp_sid), cpr["leaf_index"], cpr["tree_size"], cpr.get("hashes", []), atp["checkpoints_root"])
                ):
                    return False, proof_err, {}
            h_head = int(hc_res.details["confirmed_height"])
        hp_final = head_cp["payload"]
        # D18-B08: Enforce heartbeat_max_blocks on handover-terminal checkpoints too (only true end-of-life without handover_next_policy stops heartbeats)!
        is_eol_final = hp_final["terminal"] and "handover_next_policy" not in hp_final
        if heartbeat_max_blocks is not None and not is_eol_final and (chain.tip_height - h_head) > heartbeat_max_blocks:
            return False, heartbeat_err, {}
        d_err = self._check_smt_denial(
            sp,
            hp_final["denials_root"],
            denial_key,
            log_ctx.get("state_record"),
            log_id,
            role,
            issuer_pin,
            h_head,
            chain,
            journal=journal,
            allow_reinstatement=allow_reinstatement,
            proof_err=proof_err,
            revoked_err=revoked_err,
            state_record_inclusion=log_ctx.get("state_record_inclusion"),
            head_cp=head_cp,
            valid_log_ids=valid_lids,
            predecessor_chain=pred_chain,
            origin_bundle=origin_bundle,
            _step_budget=budget,
            _verified_nodes=verified_0x14_nodes,
        )
        if d_err:
            return False, d_err, {}
        return True, None, {
            "head_denials_root": hp_final["denials_root"],
            "head_height": h_head,
            "item_height": h_cp,
            "log_id": log_id,
            "valid_log_ids": sorted(valid_lids),
        }

    def verify_release(
        self,
        rel_env: dict[str, Any],
        chain: ChainView,
        *,
        anchor_txid: str | None = None,
        log_ctx: dict[str, Any] | None = None,
        journal: FencedJournal | None = None,
        allow_reinstatement: bool = True,
        heartbeat_max_blocks: int | None = None,
        expected_log_id: str | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
    ) -> VerifierResult:
        """Verify a Core seallink-release/1 record (eternal 0x09 or log_tracked 0x14, link.release, canonical target_id)."""
        ok_w, w_res = self._verify_object_wire(rel_env, expected_type="seallink-release/1")
        if not ok_w:
            return VerifierResult("REFUSE", w_res)
        rel_env = w_res
        rp = rel_env["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or rp["network"] != self.pinned_network or rp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        if rp["target_sha256"] != sl.artifact_target_id(rp["artifact_identity"]):
            return VerifierResult("REFUSE", "WIRE_MEMBER")
        rel_id = sl.object_id(rp)
        if rp["lifecycle"] == "eternal":
            atx = chain.get_tx(anchor_txid) if isinstance(anchor_txid, str) else None
            if self._decode_opreturn_tx(atx, chain=chain, expected_action="0x09", expected_commitment=sl.content_addr(rel_env)) is None:
                return VerifierResult("REFUSE", "CRED_ANCHOR_MISSING")
            h_anchor_opt = self._tx_confirmed_height(atx, chain)
            assert h_anchor_opt is not None
            h_anchor = h_anchor_opt
            if not self._tx_satisfies_witness_w(atx, chain):
                return VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION")
            if chain.tip_height - h_anchor + 1 < self.operator_min_depth:
                return VerifierResult("REFUSE", "CHAIN_DEPTH_INSUFFICIENT")
            i_err = self.verify_issuer_role_at_height(rp["issuer"], rel_env, "release", h_anchor, chain, journal=journal, origin_bundle=origin_bundle)
            if i_err:
                return VerifierResult("REFUSE", i_err)
        else:
            ok_lt, lt_err, _ = self._verify_log_tracked_item(
                rel_env,
                rp["log_id"],
                "release",
                rp["issuer"],
                f"rel:{rel_id}|*",
                log_ctx,
                chain,
                journal=journal,
                allow_reinstatement=allow_reinstatement,
                revoked_err="LOG_ENTRY_REVOKED",
                heartbeat_max_blocks=heartbeat_max_blocks,
                expected_log_id=expected_log_id,
                origin_bundle=origin_bundle,
                _step_budget=budget,
            )
            if not ok_lt:
                return VerifierResult("REFUSE", lt_err)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={"product_id": rp["product_id"], "release_id": rel_id, "release_seq": rp["release_seq"], "target_sha256": rp["target_sha256"]},
        )

    # ------------------------------------------------------------------
    # PROFILE-artifact-v1 Gatekeeper & Tier-2 SPV Name History (Optional Module)
    # ------------------------------------------------------------------

    def verify_artifact_ticket(
        self,
        ticket_obj: dict[str, Any],
        policy: dict[str, Any],
        chain: ChainView,
        *,
        journal: FencedJournal | None = None,
        provisional_revocations: list[dict[str, Any]] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        _step_budget: list[int] | None = None,
    ) -> VerifierResult:
        """Execute PROFILE-artifact-v1 Gatekeeper admission (m-of-n, inconclusive, absent-notary veto, release_floor, global deny-wins, O(1) handover)."""
        ok_t, tp = self._verify_object_wire(ticket_obj, expected_type="seallink-ticket/1")
        if not ok_t:
            return VerifierResult("REFUSE", tp)
        if self.enforce_schemas:
            perr = validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy, require_jsonschema=self.require_jsonschema)
            if perr:
                return VerifierResult("REFUSE", perr)
        cb_err = self._check_chain_binding(chain)
        if cb_err or tp["network"] != self.pinned_network or tp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        # M07: Check journal continuity & chain binding BEFORE chain observation (aligned with PROFILE-artifact-v1)
        jerr = self._check_journal(journal)
        if jerr:
            return VerifierResult("REFUSE", jerr)
        obs_err = self.check_chain_observation(chain, risk_class=2)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        budget = _step_budget if _step_budget is not None else [self.max_total_0x14_steps]
        target_id = sl.artifact_target_id(tp["artifact_identity"])
        if tp["target_sha256"] != target_id:
            return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
        if "bootstrap_expires_at" in policy and chain.now >= policy["bootstrap_expires_at"]:
            return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")

        trusted_notaries = policy["trusted_notaries"]
        # M08: Policy trusted_notaries MUST be unique by (name, registration) so config order can never flip verdicts
        seen_tn_policy_keys: set[str] = set()
        for tn_p in trusted_notaries:
            pk_tn = f"{tn_p['notary_pin']['name']}:{_outpoint_key(tn_p['notary_pin']['registration'])}"
            if pk_tn in seen_tn_policy_keys:
                return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
            seen_tn_policy_keys.add(pk_tn)

        trusted_rel_issuers = policy.get("trusted_release_issuers", [])
        req_claims = set(policy["required_claims"])
        allow_reinst = policy["allow_reinstatement"]
        rel_id_opt = sl.object_id(tp["release"]["payload"]) if "release" in tp else None
        trusted_present_act_ids: set[str] = set()
        for ne_pre in tp["notarizations"]:
            np_pre = ne_pre["notary_act"]["payload"]
            if any(_same_actor_reg(np_pre["notary"], tn["notary_pin"]) for tn in trusted_notaries):
                trusted_present_act_ids.add(sl.object_id(np_pre))

        def _pick_ob_for_actor(actor_pin: dict[str, Any]) -> dict[str, Any] | None:
            if origin_bundle is not None and self._origin_bundle_references_reg(origin_bundle, actor_pin["registration"]):
                return origin_bundle
            if origin_bundles_by_oid:
                anrec = chain.get_name_for_registration(actor_pin["name"], actor_pin["registration"], historical=True)
                if isinstance(anrec, dict):
                    for u_a in anrec.get("updates", []):
                        uv_a, ue_a = self._parse_update_value(u_a, actor_pin["name"])
                        if ue_a is None and isinstance(uv_a, dict):
                            oid_a = uv_a.get("link", {}).get("origin")
                            if isinstance(oid_a, str) and oid_a in origin_bundles_by_oid:
                                return origin_bundles_by_oid[oid_a]
                for cand_ob in origin_bundles_by_oid.values():
                    if self._origin_bundle_references_reg(cand_ob, actor_pin["registration"]):
                        return cand_ob
            return None

        # Provisional gossip deny-wins check (role-scoped target:/act:/rel: over closed 3-key universe, zero log-head mutation; L2-06 handover-aware!)
        for prev in (provisional_revocations or []):
            ok_pr, pr_res = self._verify_object_wire(prev, expected_type="seallink-log-revocation/1")
            if not ok_pr:
                continue
            prp = pr_res["payload"]
            if prp["network"] != self.pinned_network or prp["genesis"] != self.pinned_genesis:
                continue
            dk = prp["denial_key"]
            matched_trust = False
            if prp["role"] == "notary":
                if not (dk.startswith("act:") or dk.startswith("target:")):
                    continue
                matched_trust = any(_same_actor_reg(prp["issuer"], tn["notary_pin"]) for tn in trusted_notaries)
            elif prp["role"] == "release":
                # D18-M03: Bind release provisional revocation strictly to the actual ticket release issuer!
                if not dk.startswith("rel:") or "release" not in tp:
                    continue
                matched_trust = (
                    _same_actor_reg(prp["issuer"], tp["release"]["payload"]["issuer"])
                    and any(_same_actor_reg(prp["issuer"], tr["issuer_pin"]) for tr in trusted_rel_issuers)
                )
            if not matched_trust:
                continue
            if self.verify_issuer_role_at_height(
                prp["issuer"], pr_res, prp["role"], chain.tip_height, chain, resolve_at_tip=True, journal=journal,
                origin_bundle=_pick_ob_for_actor(prp["issuer"]),
            ) is not None:
                continue
            if (
                dk == f"target:{target_id}|*"
                or (rel_id_opt is not None and dk == f"rel:{rel_id_opt}|*")
                or any(dk == f"act:{aid}|*" for aid in trusted_present_act_ids)
            ):
                return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")

        # Optional / required release verification + release_floor check (L2-06: pin policy log_id across L1 -> L2 handovers!)
        if "release" in tp:
            rel_env = tp["release"]
            rel_p = rel_env["payload"]
            if rel_p["target_sha256"] != target_id:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            rel_head_cp_opt = tp.get("release_head_checkpoint", tp.get("release_checkpoint"))
            rel_head_lid = (
                rel_head_cp_opt.get("payload", {}).get("log_id")
                if isinstance(rel_head_cp_opt, dict) and isinstance(rel_head_cp_opt.get("payload"), dict)
                else None
            )
            tr_cands = [
                tr for tr in trusted_rel_issuers
                if _same_actor_reg(rel_p["issuer"], tr["issuer_pin"])
                and any(pref.endswith("/") and rel_p["product_id"].startswith(pref) for pref in tr["allowed_product_prefixes"])
                and (rel_p["lifecycle"] != "log_tracked" or tr.get("log_id") is not None)
            ]
            tr_match = next((tr for tr in tr_cands if tr.get("log_id") == rel_head_lid), tr_cands[0] if tr_cands else None)
            if tr_match is None:
                return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
            floor_map = policy.get("release_floor", {})
            if rel_p["product_id"] in floor_map and rel_p["release_seq"] < floor_map[rel_p["product_id"]]:
                return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
            rel_log_ctx = None
            if rel_p["lifecycle"] == "log_tracked":
                rel_log_ctx = {
                    "batch_proof": tp.get("release_batch_proof"),
                    "checkpoint": tp.get("release_checkpoint"),
                    "checkpoint_txid": tp.get("release_checkpoint_txid"),
                    "checkpoints_proof": tp.get("release_checkpoints_proof"),
                    "head_checkpoint": rel_head_cp_opt,
                    "head_checkpoint_txid": tp.get("release_head_checkpoint_txid", tp.get("release_checkpoint_txid")),
                    "predecessor_chain": tp.get("release_predecessor_chain"),
                    "smt_proof": tp.get("release_smt_proof"),
                    "state_record": tp.get("release_state_record"),
                    "state_record_inclusion": tp.get("release_state_inclusion"),
                }
            r_res = self.verify_release(
                rel_env,
                chain,
                anchor_txid=tp.get("release_anchor_txid"),
                log_ctx=rel_log_ctx,
                journal=journal,
                allow_reinstatement=allow_reinst,
                heartbeat_max_blocks=tr_match.get("heartbeat_max_blocks"),
                expected_log_id=tr_match.get("log_id") if rel_p["lifecycle"] == "log_tracked" else None,
                origin_bundle=_pick_ob_for_actor(rel_p["issuer"]),
                _step_budget=budget,
            )
            if r_res.verdict != "ADMIT":
                if r_res.refusal_code in ("LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED"):
                    return VerifierResult("REFUSE", r_res.refusal_code)
                if r_res.refusal_code in ("CRED_REVOKED_FOR_CAUSE", "LOG_ENTRY_REVOKED", "CRED_WINDOW_CLOSED"):
                    return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
        elif policy.get("require_release"):
            return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")

        # Present notarizations: skip untrusted FIRST, verify all trusted entries, enforcing global deny-wins for verified "fail"
        # regardless of notarizations[] ordering (R12-L5 / M-5, D17-B10: only verified log_tracked discharges target: veto)!
        passed_claims_by_notary: dict[str, set[str]] = {}
        seen_trusted_notaries: set[str] = set()
        seen_trusted_log_ids: set[str] = set()
        seen_log_tracked_notaries: set[str] = set()
        seen_present_all_lids: set[str] = set()
        first_non_veto_err: str | None = None
        for ne in tp["notarizations"]:
            n_env = ne["notary_act"]
            np = n_env["payload"]
            tn_match = next((tn for tn in trusted_notaries if _same_actor_reg(np["notary"], tn["notary_pin"])), None)
            if tn_match is None:
                continue
            if np["network"] != self.pinned_network or np["genesis"] != self.pinned_genesis:
                if first_non_veto_err is None:
                    first_non_veto_err = "CHAIN_MISMATCH"
                continue
            if (
                np.get("act_kind") != "artifact-notarization"
                or np["target_sha256"] != target_id
                or sl.artifact_target_id(np["details"]["artifact_identity"]) != target_id
            ):
                if first_non_veto_err is None:
                    first_non_veto_err = "TICKET_PROOF_INVALID"
                continue
            n_key = f"{np['notary']['name']}:{_outpoint_key(np['notary']['registration'])}"
            if n_key in seen_trusted_notaries:
                if first_non_veto_err is None:
                    first_non_veto_err = "TICKET_PROOF_INVALID"
                continue
            seen_trusted_notaries.add(n_key)
            act_id = sl.object_id(np)
            if journal is not None:
                acl = journal.lookup_closure({"subject_id": act_id, "subject_kind": "credential"}, legacy_key=act_id)
                if acl is not None:
                    return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
            ob_notary = _pick_ob_for_actor(np["notary"])
            if np["lifecycle"] == "log_tracked":
                # D14-B07 + L2-06: log_tracked notarizations MUST pin log_id in policy & include pinned log_id in authenticated valid_log_ids!
                if tn_match.get("log_id") is None:
                    if first_non_veto_err is None:
                        first_non_veto_err = "ARTIFACT_POLICY_DENIED"
                    continue
                n_head_cp = ne.get("head_checkpoint", ne.get("checkpoint"))
                n_log_ctx = {
                    "batch_proof": ne.get("batch_proof"),
                    "checkpoint": ne.get("checkpoint"),
                    "checkpoint_txid": ne.get("checkpoint_txid"),
                    "checkpoints_proof": ne.get("checkpoints_proof"),
                    "head_checkpoint": n_head_cp,
                    "head_checkpoint_txid": ne.get("head_checkpoint_txid", ne.get("checkpoint_txid")),
                    "predecessor_chain": ne.get("predecessor_chain"),
                    "smt_proof": ne.get("act_smt_proof"),
                    "state_record": ne.get("act_state_record"),
                    "state_record_inclusion": ne.get("act_state_inclusion"),
                }
                ok_lt, lt_err, lt_det = self._verify_log_tracked_item(
                    n_env,
                    np["log_id"],
                    "notary",
                    np["notary"],
                    f"act:{act_id}|*",
                    n_log_ctx,
                    chain,
                    journal=journal,
                    allow_reinstatement=allow_reinst,
                    proof_err="TICKET_PROOF_INVALID",
                    revoked_err="ARTIFACT_POLICY_DENIED",
                    heartbeat_max_blocks=tn_match.get("heartbeat_max_blocks"),
                    heartbeat_err="ARTIFACT_POLICY_DENIED",
                    expected_log_id=tn_match["log_id"],
                    origin_bundle=ob_notary,
                    _step_budget=budget,
                )
                if not ok_lt:
                    if lt_err in ("LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED", "ARTIFACT_POLICY_DENIED"):
                        return VerifierResult("REFUSE", lt_err)
                    if first_non_veto_err is None:
                        first_non_veto_err = lt_err
                    continue
                # Mandatory target:<target_id>|* SMT denial check against head_denials_root
                td_err = self._check_smt_denial(
                    ne.get("target_smt_proof"),
                    lt_det["head_denials_root"],
                    f"target:{target_id}|*",
                    ne.get("target_state_record"),
                    np["log_id"],
                    "notary",
                    np["notary"],
                    lt_det["head_height"],
                    chain,
                    journal=journal,
                    allow_reinstatement=allow_reinst,
                    proof_err="TICKET_PROOF_INVALID",
                    revoked_err="ARTIFACT_POLICY_DENIED",
                    state_record_inclusion=ne.get("target_state_inclusion"),
                    head_cp=n_log_ctx["head_checkpoint"],
                    valid_log_ids=set(lt_det.get("valid_log_ids", [np["log_id"]])),
                    predecessor_chain=ne.get("predecessor_chain"),
                    origin_bundle=ob_notary,
                    _step_budget=budget,
                )
                if td_err:
                    if td_err in ("LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED", "ARTIFACT_POLICY_DENIED"):
                        return VerifierResult("REFUSE", td_err)
                    if first_non_veto_err is None:
                        first_non_veto_err = td_err
                    continue
                # D17-B10: Only a fully verified log_tracked notarization (with target: veto checked!) discharges the notary's pinned log_id!
                seen_trusted_log_ids.add(tn_match["log_id"])
                seen_log_tracked_notaries.add(n_key)
                seen_present_all_lids |= set(lt_det.get("valid_log_ids", [tn_match["log_id"]]))
            else:
                n_res = self.verify_notary_act(n_env, ne.get("anchor_txid"), chain, journal=journal, origin_bundle=ob_notary, _step_budget=budget)
                if n_res.verdict != "ADMIT":
                    if n_res.refusal_code in ("CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED"):
                        return VerifierResult("REFUSE", n_res.refusal_code)
                    if n_res.refusal_code in ("CRED_REVOKED_FOR_CAUSE", "SEAL_SPENT"):
                        return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
                    if first_non_veto_err is None:
                        first_non_veto_err = "TICKET_PROOF_INVALID"
                    continue
            passed_here: set[str] = set()
            for cl in np["details"]["claims"]:
                if cl["verdict"] == "fail":
                    # Immediate global deny-wins veto (never masked by earlier malformed notarizations!)
                    return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
                if cl["verdict"] == "pass":
                    passed_here.add(cl["claim_id"])
            passed_claims_by_notary[n_key] = passed_here

        if first_non_veto_err is not None:
            return VerifierResult("REFUSE", first_non_veto_err)

        # Absent-notary target: veto proofs (reject duplicate log_id/actor AND overlap with verified log_tracked notarizations; D17-B10, L2-06, L5-M02!)
        absent_by_log: dict[str, dict[str, Any]] = {}
        absent_by_actor: dict[str, dict[str, Any]] = {}
        for ap_item in tp.get("absent_notary_proofs", []):
            ap_lid = ap_item["log_id"]
            if ap_lid in absent_by_log or ap_lid in seen_trusted_log_ids or ap_lid in seen_present_all_lids:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            absent_by_log[ap_lid] = ap_item
            hp_pre = ap_item["head_checkpoint"]["payload"]
            if hp_pre.get("role") == "notary":
                ak_pre = f"{hp_pre['issuer']['name']}:{_outpoint_key(hp_pre['issuer']['registration'])}"
                if ak_pre in absent_by_actor or ak_pre in seen_log_tracked_notaries:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                absent_by_actor[ak_pre] = ap_item
        for tn in trusted_notaries:
            tn_key = f"{tn['notary_pin']['name']}:{_outpoint_key(tn['notary_pin']['registration'])}"
            tn_lid = tn.get("log_id")
            # D17-B10: Do NOT skip when tn_key only submitted a 0x04 eternal/revocable act; require tn_lid in seen_trusted_log_ids!
            if tn_lid is None or tn_lid in seen_trusted_log_ids:
                continue
            ap_item = absent_by_log.get(tn_lid) or absent_by_actor.get(tn_key)
            if ap_item is None:
                if policy["mode"] == "hardened":
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                continue
            hp_a = ap_item["head_checkpoint"]["payload"]
            # L5-M02: Validate role, issuer, and log_id alignment BEFORE calling verify_log_checkpoint(..., journal=journal)!
            if (
                hp_a["role"] != "notary"
                or not _same_actor_reg(hp_a["issuer"], tn["notary_pin"])
                or (ap_item["log_id"] != tn_lid and ap_item["log_id"] != hp_a["log_id"])
            ):
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            ob_abs = _pick_ob_for_actor(tn["notary_pin"])
            h_res = self.verify_log_checkpoint(
                ap_item["head_checkpoint"], ap_item["head_checkpoint_txid"], chain,
                journal=journal, predecessor_chain=ap_item.get("predecessor_chain"), origin_bundle=ob_abs,
                expected_log_id=tn_lid, _step_budget=budget,
            )
            if h_res.verdict != "ADMIT":
                if h_res.refusal_code in ("LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED"):
                    return VerifierResult("REFUSE", h_res.refusal_code)
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            hb_max = tn.get("heartbeat_max_blocks")
            is_eol_abs = hp_a["terminal"] and "handover_next_policy" not in hp_a
            if hb_max is not None and not is_eol_abs and (chain.tip_height - int(h_res.details["confirmed_height"])) > hb_max:
                return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
            ad_err = self._check_smt_denial(
                ap_item["target_smt_proof"],
                hp_a["denials_root"],
                f"target:{target_id}|*",
                ap_item.get("target_state_record"),
                hp_a["log_id"],
                "notary",
                tn["notary_pin"],
                int(h_res.details["confirmed_height"]),
                chain,
                journal=journal,
                allow_reinstatement=allow_reinst,
                proof_err="TICKET_PROOF_INVALID",
                revoked_err="ARTIFACT_POLICY_DENIED",
                state_record_inclusion=ap_item.get("target_state_inclusion"),
                head_cp=ap_item["head_checkpoint"],
                valid_log_ids=set(h_res.details.get("valid_log_ids", [tn_lid])),
                predecessor_chain=ap_item.get("predecessor_chain"),
                origin_bundle=ob_abs,
                _step_budget=budget,
            )
            if ad_err:
                return VerifierResult("REFUSE", ad_err)

        # Quorum m-of-n evaluation over required_claims (inconclusive abstains even when required_claims == []!)
        quorum_m = policy["quorum_m"]
        if req_claims:
            for rc in sorted(req_claims):
                cnt = sum(1 for cs in passed_claims_by_notary.values() if rc in cs)
                if cnt < quorum_m:
                    return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")
        elif sum(1 for cs in passed_claims_by_notary.values() if cs) < quorum_m:
            return VerifierResult("REFUSE", "ARTIFACT_POLICY_DENIED")

        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={"target_sha256": target_id, "verified_notaries": sorted(passed_claims_by_notary.keys())},
        )

    def verify_tier2_name_history_page(
        self,
        page_obj: dict[str, Any] | bytes,
        expected_owner_policy: dict[str, Any],
        *,
        trusted_checkpoint: dict[str, Any] | None = None,
        expected_cursor: dict[str, Any] | None = None,
        current_time: int | None = None,
        minimum_chainwork: int = 0,
        allow_unresolved_voluntary_rebind: bool = False,
    ) -> VerifierResult:
        """Verify PROFILE-artifact-v1 Tier-2 SPV seallink-tier2-name-history/1 page (#5 mandatory non-regtest checkpoint, nc28.0 MTP(11), verifier-carried expected_cursor, strict FIRSTUPDATE Page 1, unconditional expiry, transfer continuity)."""
        ok_p, pp = self._verify_object_wire(page_obj, expected_type="seallink-tier2-name-history/1")
        if not ok_p:
            return VerifierResult("REFUSE", pp)
        if (
            self.binding_profile is None
            or not self.binding_profile.supports_namecoin_spv
            or pp["network"] not in ("main", "regtest")
            or pp["network"] != self.pinned_network
            or pp["genesis"] != self.pinned_genesis
        ):
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        def _compile_t2_owner_spk(pol: Any) -> str | None:
            if not isinstance(pol, dict) or pol.get("kind") == "branch":
                return None
            try:
                return sl.compile_script_policy(pol)[0].hex()
            except ValueError:
                return None

        init_owner_spk = _compile_t2_owner_spk(expected_owner_policy)
        if init_owner_spk is None:
            return VerifierResult("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")
        if len(pp["updates"]) > pp["limit"]:
            return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")

        headers = pp["headers"]
        is_non_regtest = not self.binding_profile.is_regtest
        # Decision #5 (L4-04): On non-regtest, BOTH current_time AND trusted_checkpoint are unconditionally mandatory!
        if is_non_regtest:
            if current_time is None or trusted_checkpoint is None:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
        if trusted_checkpoint is not None:
            if not isinstance(trusted_checkpoint, dict) or (
                self.enforce_schemas
                and validate_against_schema(
                    "schemas/profile-artifact.schema.json#/$defs/TrustedHeaderCheckpoint",
                    trusted_checkpoint,
                    require_jsonschema=self.require_jsonschema,
                )
                is not None
            ):
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")

        header_hashes_by_h: dict[int, str] = {}
        header_times_by_h: dict[int, int] = {}
        recent_times: list[int] = []
        prev_h: int | None = None
        prev_hash_le: bytes | None = None
        prev_bits: int | None = None
        prev_ntime: int | None = None
        total_chainwork = 0
        pinned_epoch_start_time: int | None = int(trusted_checkpoint["epoch_start_time"]) if trusted_checkpoint is not None else None
        for h_idx, h_ent in enumerate(headers):
            hdr = bytes.fromhex(h_ent["header_hex"])
            h_num = int(h_ent["height"])
            ver, ntime, nbits = struct.unpack("<I", hdr[0:4])[0], struct.unpack("<I", hdr[68:72])[0], struct.unpack("<I", hdr[72:76])[0]
            bhash_le = sl.dsha256(hdr)
            bhash_hex = bhash_le[::-1].hex()
            if h_num == 0:
                if bhash_hex != self.pinned_genesis:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                if pinned_epoch_start_time is None:
                    pinned_epoch_start_time = ntime
            if h_idx == 0 and trusted_checkpoint is not None:
                r11 = [int(t) for t in trusted_checkpoint["recent_11_times"]]
                # L4-05: Exact length min(height + 1, 11) required for nc28.0 MTP(11)!
                if (
                    h_num != int(trusted_checkpoint["height"])
                    or bhash_hex != trusted_checkpoint["block_hash"]
                    or f"{nbits:08x}" != trusted_checkpoint["nbits_hex"]
                    or len(r11) != min(h_num + 1, 11)
                    or r11[-1] != ntime
                ):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                recent_times = r11[:-1]
            if ver & 0x00000100:
                if "auxpow" not in h_ent or not sl.verify_namecoin_auxpow(h_ent["header_hex"], h_ent["auxpow"], network=pp["network"], height=h_num):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            else:
                if not sl.verify_namecoin_header_pow(h_ent["header_hex"], network=pp["network"], height=h_num):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            # L4-05: nc28.0 ContextualCheckBlockHeader MTP(min(11, height)) on EVERY subsequent header (win[len // 2])!
            if h_idx > 0 and recent_times:
                win = sorted(recent_times[-11:])
                if ntime <= win[len(win) // 2]:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if current_time is not None and ntime > current_time + 7200:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if prev_h is not None:
                if h_num != prev_h + 1 or hdr[4:36] != prev_hash_le:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                exp_bits: int | None = prev_bits
                if is_non_regtest and h_num % 2016 == 0:
                    anc_h = sl.namecoin_retarget_ancestor_height(h_num, network="main")
                    ep_start = header_times_by_h.get(anc_h, pinned_epoch_start_time)
                    exp_bits = (
                        sl.compute_namecoin_next_bits(prev_bits, int(ep_start), prev_ntime, network="main")
                        if (ep_start is not None and prev_bits is not None and prev_ntime is not None)
                        else None
                    )
                    next_anc_h = sl.namecoin_retarget_ancestor_height(h_num + 2016, network="main")
                    pinned_epoch_start_time = prev_ntime if next_anc_h == h_num - 1 else ntime
                if exp_bits is None or nbits != exp_bits:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            total_chainwork += (1 << 256) // (sl.bits_to_target(nbits) + 1)
            header_hashes_by_h[h_num] = bhash_hex
            header_times_by_h[h_num] = ntime
            recent_times.append(ntime)
            prev_h, prev_hash_le, prev_bits, prev_ntime = h_num, bhash_le, nbits, ntime

        if total_chainwork < minimum_chainwork:
            return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")

        assert prev_h is not None and prev_bits is not None and prev_ntime is not None
        computed_nhc: dict[str, Any] = {
            "block_hash": header_hashes_by_h[prev_h],
            "epoch_start_time": int(pinned_epoch_start_time) if pinned_epoch_start_time is not None else int(header_times_by_h[int(headers[0]["height"])]),
            "height": prev_h,
            "nbits_hex": f"{prev_bits:08x}",
            "recent_11_times": list(recent_times[-11:]),
        }
        if "next_header_checkpoint" in pp:
            nhc = pp["next_header_checkpoint"]
            if (
                int(nhc["height"]) != computed_nhc["height"]
                or nhc["block_hash"] != computed_nhc["block_hash"]
                or nhc["nbits_hex"] != computed_nhc["nbits_hex"]
                or int(nhc["epoch_start_time"]) != computed_nhc["epoch_start_time"]
                or ("recent_11_times" in nhc and [int(t) for t in nhc["recent_11_times"]] != computed_nhc["recent_11_times"])
            ):
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")

        name_expiry = self.binding_profile.name_expiry_blocks
        verified_updates: list[dict[str, Any]] = []

        # L4-01 / D18-DEC-5: Mandatory verifier-carried expected_cursor binding + explicit Page-1 non-authorizing header bridge + registration_height!
        has_cursor_fields = any(k in pp for k in ("cursor_txid", "cursor_vout", "cursor_height", "cursor_owner_policy"))
        reg_h_t2: int | None = None
        if expected_cursor is None:
            if has_cursor_fields:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if not pp["updates"]:
                if not pp.get("has_more"):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                return VerifierResult(
                    "ADMIT",
                    None,
                    outcome="executed",
                    details={
                        "bridged_pre_registration": True,
                        "final_owner_policy": None,
                        "name": pp["name"],
                        "next_cursor": None,
                        "next_header_checkpoint": computed_nhc,
                        "verified_tip_height": prev_h,
                        "verified_updates": [],
                    },
                )
            cur_owner_pol = copy.deepcopy(expected_owner_policy)
            cur_owner_spk = init_owner_spk
            expected_prev: tuple[str, int] = (pp["registration"]["txid"], int(pp["registration"]["vout"]))
            prev_h_u: int | None = None
            allow_fu_match = True
        else:
            if (
                not isinstance(expected_cursor, dict)
                or not all(k in expected_cursor for k in ("txid", "vout", "height", "owner_policy", "registration_height"))
                or isinstance(expected_cursor["registration_height"], bool)
                or not isinstance(expected_cursor["registration_height"], int)
                or expected_cursor["registration_height"] < 0
                or expected_cursor["registration_height"] > int(expected_cursor["height"])
                or not all(k in pp for k in ("cursor_txid", "cursor_vout", "cursor_height"))
                or pp["cursor_txid"] != expected_cursor["txid"]
                or int(pp["cursor_vout"]) != int(expected_cursor["vout"])
                or int(pp["cursor_height"]) != int(expected_cursor["height"])
            ):
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            reg_h_t2 = int(expected_cursor["registration_height"])
            cur_owner_pol = copy.deepcopy(expected_cursor["owner_policy"])
            cur_owner_spk_opt = _compile_t2_owner_spk(cur_owner_pol)
            if cur_owner_spk_opt is None:
                return VerifierResult("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")
            cur_owner_spk = cur_owner_spk_opt
            if "cursor_owner_policy" in pp:
                c_pol_spk = sl.compile_script_policy(pp["cursor_owner_policy"])[0].hex()
                if c_pol_spk != cur_owner_spk:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            expected_prev = (expected_cursor["txid"], int(expected_cursor["vout"]))
            prev_h_u = int(expected_cursor["height"])
            allow_fu_match = False

        prev_bhash_u: str | None = None
        prev_tx_index_u: int = -1

        for idx, upd_p in enumerate(pp["updates"]):
            uh = int(upd_p["block_height"])
            if prev_h_u is not None:
                if uh < prev_h_u or uh >= prev_h_u + name_expiry:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                if idx > 0 and uh == prev_h_u and (upd_p["block_hash"] != prev_bhash_u or int(upd_p["tx_index"]) < prev_tx_index_u + 1):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if header_hashes_by_h.get(uh) != upd_p["block_hash"]:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            ok_spv, spv_res = sl.verify_segwit_name_update_proof(upd_p, cur_owner_pol, pp["name"])
            if not ok_spv or not isinstance(spv_res, dict):
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            pu = spv_res["parsed_update"]
            # L4-02: Page 1 updates[0] MUST strictly be OP_NAME_FIRSTUPDATE matching registration!
            if idx == 0 and allow_fu_match:
                chain_link_ok = pu["op"] == "NAME_FIRSTUPDATE" and (spv_res["txid"], spv_res["name_vout"]) == expected_prev
                if chain_link_ok:
                    reg_h_t2 = uh
            else:
                chain_link_ok = pu["op"] == "NAME_UPDATE" and (spv_res["spent_prev_txid"], spv_res["spent_prev_vout"]) == expected_prev
            if not chain_link_ok:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            signing_owner_pol = copy.deepcopy(cur_owner_pol)
            new_spk = spv_res["new_trailing_script_pubkey"]
            owner_rotated = new_spk != cur_owner_spk
            # H-1d & D14-B08: Validate 520B JCS (strict no-LF), closed name-value.schema.json, & SL-IDEN-003 disjointness on owner-authored values!
            if pu["value"] != "" and spv_res["owner_authored"]:
                ok_v, v_obj_t2 = sl.jcs_validate(pu["value"].encode("utf-8"), max_bytes=520, allow_typed_lf=False)
                if not ok_v or (
                    self.enforce_schemas
                    and validate_against_schema("schemas/name-value.schema.json", v_obj_t2, require_jsonschema=self.require_jsonschema) is not None
                ):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                if not self._check_name_value_disjointness(v_obj_t2, signing_owner_pol):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            # D14-B08 + D17-H03 / L4-06 / D18-DEC-5: SLNK frames authorized by SIGHASH_ALL owner/prev_owner; enforce registration_height <= h_c <= uh for 0x0b!
            slnk_authorized = spv_res["owner_authored"] if pu["op"] == "NAME_FIRSTUPDATE" else spv_res["prev_owner_sighash_all"]
            slnk_decoded: dict[str, Any] | None = None
            if slnk_authorized:
                slnk_b, bad_slnk = self._extract_slnk_bytes_strict({"opreturns": spv_res["opreturns"]})
                if bad_slnk or slnk_b is not None:
                    try:
                        dec_s = sl.decode_opreturn_with_criticality(b"" if (bad_slnk or slnk_b is None) else slnk_b)
                    except ValueError:
                        return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                    if dec_s.get("critical_scope") == "forward_only":
                        if not owner_rotated:
                            return VerifierResult("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
                    elif dec_s.get("action") == "0x0b":
                        if reg_h_t2 is None or dec_s["h_c"] < reg_h_t2 or dec_s["h_c"] > uh:
                            return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                        slnk_decoded = dec_s
                    elif dec_s.get("action") == "0x13":
                        if not owner_rotated:
                            if not allow_unresolved_voluntary_rebind:
                                return VerifierResult("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
                            slnk_decoded = dec_s
                    else:
                        slnk_decoded = dec_s
            # BLK-8 / H-1b / H05: Evolve expected owner_policy on authorized cold P2WPKH OR P2WSH m-of-n rotation!
            if owner_rotated and idx + 1 != len(pp["updates"]):
                try:
                    nxt_tx = sl.parse_raw_tx(bytes.fromhex(pp["updates"][idx + 1]["tx_hex"]))
                    for vin_n in nxt_tx["vin"]:
                        if vin_n["prev_txid"] == spv_res["txid"] and vin_n["prev_vout"] == spv_res["name_vout"]:
                            wit_n = vin_n["witness"]
                            cand_pol: dict[str, Any] | None = None
                            if len(wit_n) == 2 and len(wit_n[1]) == 33 and sl.is_valid_compressed_pubkey(wit_n[1].hex()):
                                cand_pol = {"kind": "key", "pk": wit_n[1].hex()}
                            elif len(wit_n) >= 3 and len(new_spk) == 68 and new_spk.startswith("0020") and sl.sha256(wit_n[-1]).hex() == new_spk[4:]:
                                cand_pol = sl.parse_p2wsh_multisig_script(wit_n[-1])
                            if cand_pol is not None and sl.compile_script_policy(cand_pol)[0].hex() == new_spk:
                                cur_owner_pol = cand_pol
                                cur_owner_spk = new_spk
                            break
                except (ValueError, KeyError, TypeError):
                    pass
            vu_entry: dict[str, Any] = {
                "block_height": uh,
                "name_vout": spv_res["name_vout"],
                "new_trailing_script_pubkey": new_spk,
                "op": pu["op"],
                "owner_authored": spv_res["owner_authored"],
                "owner_policy": signing_owner_pol,
                "owner_rotated": owner_rotated,
                "prev_owner_sighash_all": spv_res["prev_owner_sighash_all"],
                "txid": spv_res["txid"],
                "value": pu["value"],
            }
            if slnk_decoded is not None:
                vu_entry["slnk_frame"] = slnk_decoded
            verified_updates.append(vu_entry)
            expected_prev = (spv_res["txid"], spv_res["name_vout"])
            prev_h_u = uh
            prev_bhash_u = upd_p["block_hash"]
            prev_tx_index_u = int(upd_p["tx_index"])

        # L4-03 / L5-M03: Unconditional monotonic tip & name expiry check on EVERY page (terminal AND continuation)!
        if prev_h_u is not None:
            if prev_h < prev_h_u:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if prev_h >= prev_h_u + name_expiry:
                return VerifierResult("REFUSE", "NAME_EXPIRED")

        final_owner_pol: dict[str, Any] | None = cur_owner_pol
        if "next_cursor" in pp:
            nc = pp["next_cursor"]
            if nc.get("registration_height") != reg_h_t2:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            if verified_updates:
                if nc["height"] != prev_h_u or nc["txid"] != expected_prev[0] or nc["vout"] != expected_prev[1]:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                nc_spk = sl.compile_script_policy(nc["owner_policy"])[0].hex()
                if nc_spk != verified_updates[-1]["new_trailing_script_pubkey"]:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            else:
                if (
                    "cursor_txid" not in pp
                    or prev_h_u is None
                    or nc["height"] != prev_h_u
                    or nc["txid"] != expected_prev[0]
                    or nc["vout"] != expected_prev[1]
                ):
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                nc_spk = sl.compile_script_policy(nc["owner_policy"])[0].hex()
                if nc_spk != cur_owner_spk:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            final_owner_pol = copy.deepcopy(nc["owner_policy"])
        elif verified_updates and verified_updates[-1]["owner_rotated"]:
            if "final_owner_policy" in pp:
                fp_spk = sl.compile_script_policy(pp["final_owner_policy"])[0].hex()
                if fp_spk != verified_updates[-1]["new_trailing_script_pubkey"]:
                    return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
                final_owner_pol = copy.deepcopy(pp["final_owner_policy"])
            else:
                final_owner_pol = None
        elif "final_owner_policy" in pp:
            fp_spk = sl.compile_script_policy(pp["final_owner_policy"])[0].hex()
            if fp_spk != cur_owner_spk:
                return VerifierResult("REFUSE", "TICKET_PROOF_INVALID")
            final_owner_pol = copy.deepcopy(pp["final_owner_policy"])

        res_details: dict[str, Any] = {
            "final_owner_policy": final_owner_pol,
            "name": pp["name"],
            "next_header_checkpoint": computed_nhc,
            "verified_tip_height": prev_h,
            "verified_updates": verified_updates,
        }
        # L4-01 / D18-DEC-5: Return verifier-computed next_cursor including registration_height!
        if pp.get("has_more") and prev_h_u is not None and final_owner_pol is not None and reg_h_t2 is not None:
            res_details["next_cursor"] = {
                "height": prev_h_u,
                "owner_policy": copy.deepcopy(final_owner_pol),
                "registration_height": reg_h_t2,
                "txid": expected_prev[0],
                "vout": expected_prev[1],
            }
        return VerifierResult("ADMIT", None, outcome="executed", details=res_details)

    def verify_verdict(
        self,
        verdict_env: dict[str, Any],
        contract_obj: dict[str, Any],
        chain: ChainView,
        *,
        prev_verdict_env: dict[str, Any] | None = None,
        anchor_txid: str | None = None,
        journal: FencedJournal | None = None,
    ) -> VerifierResult:
        """Verify seallink-verdict/1 against contract.moderation, chained prev_verdict_env, & optional 0x03 frame (SPEC-05 §3, L2-16)."""
        ok_v, v_res = self._verify_object_wire(verdict_env, expected_type="seallink-verdict/1")
        if not ok_v:
            return VerifierResult("REFUSE", v_res)
        verdict_env = v_res
        ok_c, c_res = self._verify_object_wire(contract_obj, expected_type="seallink-contract/1")
        if not ok_c:
            return VerifierResult("REFUSE", c_res)
        vp = verdict_env["payload"]
        cb_err = self._check_chain_binding(chain)
        if (
            cb_err
            or vp["network"] != self.pinned_network
            or vp["genesis"] != self.pinned_genesis
            or c_res["network"] != self.pinned_network
            or c_res["genesis"] != self.pinned_genesis
        ):
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        if anchor_txid is not None:
            obs_err = self.check_chain_observation(chain, risk_class=2)
            if obs_err:
                return VerifierResult("REFUSE", obs_err)
        mod = c_res.get("moderation")
        if not mod or vp["contract_id"] != sl.object_id(c_res) or vp["rules_sha256"] != mod["rules_sha256"]:
            return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
        mod_pol = {"m": 1, "pks": [mod["moderator_key"]]}
        if vp["ordinal"] >= 2:
            if prev_verdict_env is None:
                return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
            ok_pv, pv_res = self._verify_object_wire(prev_verdict_env, expected_type="seallink-verdict/1")
            if not ok_pv:
                return VerifierResult("REFUSE", pv_res)
            pvp = pv_res["payload"]
            if pvp["network"] != self.pinned_network or pvp["genesis"] != self.pinned_genesis:
                return VerifierResult("REFUSE", "CHAIN_MISMATCH")
            if (
                pvp["ordinal"] != vp["ordinal"] - 1
                or pvp["contract_id"] != vp["contract_id"]
                or pvp["grant_id"] != vp["grant_id"]
                or pvp["rules_sha256"] != mod["rules_sha256"]
                or vp.get("prev_verdict_id") != sl.object_id(pvp)
            ):
                return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
            ok_ps, pscode = sl.verify_signature_set(
                sl.signing_digest(pvp),
                pv_res["signatures"],
                expected_policy=mod_pol,
                obj_type="seallink-verdict/1",
            )
            if not ok_ps:
                return VerifierResult("REFUSE", pscode)
        ok_s, scode = sl.verify_signature_set(
            sl.signing_digest(vp),
            verdict_env["signatures"],
            expected_policy=mod_pol,
            obj_type="seallink-verdict/1",
        )
        if not ok_s:
            return VerifierResult("REFUSE", scode)
        if anchor_txid is not None:
            atx = chain.get_tx(anchor_txid)
            if self._decode_opreturn_tx(atx, chain=chain, require_confirmed=False, expected_action="0x03", expected_commitment=sl.signing_digest(vp).hex()) is None:
                return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        return VerifierResult("ADMIT", None, outcome="executed", details={"verdict_id": sl.object_id(vp)})

    @staticmethod
    def _seal_allows_termination_branch(spol: dict[str, Any], branch: str) -> bool:
        """Map contract.seal.script_policy strictly to allowed termination_branch values (SPEC-05 §2.3 SL-CONT-005)."""
        kind = spol.get("kind")
        if kind in ("key", "multisig"):
            return branch == "issuer_only"
        tmpl = spol.get("template") if kind == "branch" else None
        if tmpl == "either_of_2":
            return branch == "either_party"
        if tmpl == "both_of_2":
            return branch == "both_together"
        return tmpl == "arbiter_or_both" and branch in ("arbiter", "both_together")

    def _verify_0x08_witness_branch(
        self,
        c_seal: dict[str, Any],
        stx: dict[str, Any],
        termination_branch: str,
        exp_c_ws: bytes | None,
    ) -> bool:
        """Verify that the spent contract.seal witness branch cryptographically matches termination_branch (SPEC-05 §2.3, D18-H04)."""
        seal_inp = next(
            (
                inp
                for inp in (stx.get("inputs") or [])
                if isinstance(inp, dict) and inp.get("prev_txid") == c_seal["txid"] and inp.get("prev_vout") == c_seal["vout"]
            ),
            None,
        )
        if seal_inp is None:
            return False
        wit = seal_inp.get("witness")
        if not isinstance(wit, list) or len(wit) < 2:
            return False
        spol = c_seal["script_policy"]
        kind = spol.get("kind")
        if kind == "key":
            return len(wit) == 2 and wit[-1] == spol["pk"] and self._is_der_sighash_all(wit[0])
        if exp_c_ws is None or wit[-1] != exp_c_ws.hex():
            return False
        if kind == "multisig":
            m = int(spol["m"])
            return len(wit) == m + 2 and wit[0] == "" and all(self._is_der_sighash_all(x) for x in wit[1:-1])
        tpl = spol.get("template")
        keys = spol["keys"]
        if tpl == "either_of_2":
            a_spec, b_spec = keys["a"], keys["b"]
            if isinstance(a_spec, str) and isinstance(b_spec, str):
                return len(wit) == 3 and wit[0] == "" and self._is_der_sighash_all(wit[1])
            sel = wit[-2]
            if sel not in ("", "01"):
                return False
            chosen = a_spec if sel == "01" else b_spec
            if isinstance(chosen, str):
                return len(wit) == 3 and self._is_der_sighash_all(wit[0])
            m_c = int(chosen["m"])
            return len(wit) == m_c + 3 and wit[0] == "" and all(self._is_der_sighash_all(x) for x in wit[1:-2])
        if tpl == "both_of_2":
            a_spec, b_spec = keys["a"], keys["b"]
            if isinstance(a_spec, str) and isinstance(b_spec, str):
                return len(wit) == 4 and wit[0] == "" and self._is_der_sighash_all(wit[1]) and self._is_der_sighash_all(wit[2])
            exp_items = (1 if isinstance(a_spec, str) else int(a_spec["m"]) + 1) + (1 if isinstance(b_spec, str) else int(b_spec["m"]) + 1)
            return len(wit) == exp_items + 1
        if tpl == "arbiter_or_both":
            sel = wit[-2]
            if termination_branch == "both_together":
                return (
                    sel == "01"
                    and len(wit) == 5
                    and wit[0] == ""
                    and self._is_der_sighash_all(wit[1])
                    and self._is_der_sighash_all(wit[2])
                )
            if termination_branch == "arbiter":
                if sel != "":
                    return False
                arb = keys["arbiter"]
                if isinstance(arb, str):
                    return len(wit) == 3 and self._is_der_sighash_all(wit[0])
                m_a = int(arb["m"])
                return len(wit) == m_a + 3 and wit[0] == "" and all(self._is_der_sighash_all(x) for x in wit[1:-2])
        return False

    def verify_termination(
        self,
        term_env: dict[str, Any],
        contract_obj: dict[str, Any],
        chain: ChainView,
        *,
        spend_txid: str | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
    ) -> VerifierResult:
        """Verify seallink-termination/1 (autonomous party, arbiter, or ward guardian_approvals[]) and optional 0x08 contract-seal spend frame (SPEC-05 §2.3, #6d, L3-17)."""
        ok_t, t_res = self._verify_object_wire(term_env, expected_type="seallink-termination/1")
        if not ok_t:
            return VerifierResult("REFUSE", t_res)
        term_env = t_res
        ok_c, c_res = self._verify_object_wire(contract_obj, expected_type="seallink-contract/1")
        if not ok_c:
            return VerifierResult("REFUSE", c_res)
        tp = term_env["payload"]
        cb_err = self._check_chain_binding(chain)
        if (
            cb_err
            or tp["network"] != self.pinned_network
            or tp["genesis"] != self.pinned_genesis
            or c_res["network"] != self.pinned_network
            or c_res["genesis"] != self.pinned_genesis
        ):
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        if tp["contract_id"] != sl.object_id(c_res):
            return VerifierResult("REFUSE", "CONTRACT_ID_MISMATCH")

        c_seal = c_res.get("seal")
        if isinstance(c_seal, dict):
            if not self._seal_allows_termination_branch(c_seal["script_policy"], tp["termination_branch"]):
                return VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH")
        elif spend_txid is not None:
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")

        def _verify_0x08_spend() -> str | None:
            if spend_txid is None:
                return None
            assert isinstance(c_seal, dict)
            try:
                exp_c_spk, exp_c_ws = sl.compile_script_policy(c_seal["script_policy"])
            except (ValueError, KeyError, TypeError):
                return "CHAIN_SCRIPT_UNSUPPORTED"
            c_tx = chain.get_tx(c_seal["txid"])
            c_h = self._tx_confirmed_height(c_tx, chain)
            c_out = chain.get_output(c_seal["txid"], c_seal["vout"])
            if (
                c_tx is None
                or c_h is None
                or not c_out
                or c_out.get("script_pubkey_hex") != exp_c_spk.hex()
            ):
                return "CONTRACT_SEAL_MISSING"
            if not self._tx_satisfies_witness_w(c_tx, chain):
                return "CHAIN_TX_CONSTRUCTION"
            if c_out.get("spent_by_txid") != spend_txid:
                return "CHAIN_FRAME_INVALID"
            stx = chain.get_tx(spend_txid)
            if self._decode_opreturn_tx(stx, chain=chain, require_confirmed=False, expected_action="0x08", expected_commitment=sl.signing_digest(tp).hex()) is None:
                return "CHAIN_FRAME_INVALID"
            if not self._tx_spends_outpoint(stx, c_seal):
                return "CHAIN_FRAME_INVALID"
            if not self._tx_satisfies_witness_w(stx, chain):
                return "CHAIN_TX_CONSTRUCTION"
            if not self._verify_0x08_witness_branch(c_seal, stx, tp["termination_branch"], exp_c_ws):
                return "CHAIN_FRAME_INVALID"
            return None

        # Ward guardian_approvals[] termination path (forbid arbiter branch via ward guardians)
        if "guardian_approvals" in term_env:
            if tp["termination_branch"] == "arbiter":
                return VerifierResult("REFUSE", "WIRE_SIGNATURE")
            gc = tp["guardian_context"]
            ward_pt = next((pt for pt in c_res.get("parties", []) if pt.get("ward_origin_id") == gc["origin_id"]), None)
            if ward_pt is None:
                return VerifierResult("REFUSE", "WIRE_SIGNATURE")
            ob_w = self._pick_origin_bundle_for_oid(gc["origin_id"], origin_bundle, origin_bundles_by_oid)
            wstate, oerr = self.verify_origin_and_status(ob_w, chain, journal=journal)
            if oerr:
                return VerifierResult("REFUSE", oerr)
            assert wstate is not None
            if wstate["capacity"] != "ward":
                return VerifierResult("REFUSE", "GUARDIAN_QUORUM_UNMET")
            if "name_pin" in ward_pt:
                eb_w = wstate.get("effective_binding", wstate["binding"])
                if not _name_pin_equal(eb_w, ward_pt["name_pin"]):
                    return VerifierResult("REFUSE", "ORIGIN_BINDING_INVALID")
            ok_g, gerr, gdet = self.verify_ward_approvals(
                term_env, wstate, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
            )
            if not ok_g:
                return VerifierResult("REFUSE", gerr)
            sp_err = _verify_0x08_spend()
            if sp_err:
                return VerifierResult("REFUSE", sp_err)
            return VerifierResult("ADMIT", None, outcome="executed", details={"termination_id": sl.object_id(tp), **gdet})

        # Strict arbiter vs ordinary-party BIP-340 pubkey-set disjointness (D18-H04: NEVER allow shared party pubkeys inside arbiter policy!)
        all_party_pks: set[str] = {
            pk
            for pt in c_res.get("parties", [])
            if isinstance(pt.get("signing_policy"), dict)
            for pk in pt["signing_policy"].get("pks", [])
        }
        sig_norm = _normalize_policy(term_env["signatures"]["policy"])
        matched_pol: dict[str, Any] | None = None
        matched_party: dict[str, Any] | None = None
        if tp["termination_branch"] == "arbiter":
            arb_pols: list[dict[str, Any]] = []
            arb_pol = c_res.get("arbiter_signing_policy")
            if isinstance(arb_pol, dict) and set(arb_pol.get("pks", [])).isdisjoint(all_party_pks):
                arb_pols.append(arb_pol)
            mod = c_res.get("moderation")
            if isinstance(mod, dict) and isinstance(mod.get("moderator_key"), str):
                mp = {"m": 1, "pks": [mod["moderator_key"]]}
                if mod["moderator_key"] not in all_party_pks:
                    arb_pols.append(mp)
            matched_pol = next((pol for pol in arb_pols if _normalize_policy(pol) == sig_norm), None)
        else:
            for pt in c_res.get("parties", []):
                if "signing_policy" in pt and _normalize_policy(pt["signing_policy"]) == sig_norm:
                    matched_pol = pt["signing_policy"]
                    matched_party = pt
                    break
        if matched_pol is None:
            return VerifierResult("REFUSE", "WIRE_SIGNATURE")
        ok_s, scode = sl.verify_signature_set(
            sl.signing_digest(tp), term_env["signatures"], expected_policy=matched_pol, obj_type="seallink-termination/1"
        )
        if not ok_s:
            return VerifierResult("REFUSE", scode)
        # Autonomous named party: enforce live name resolution, universal origin gate, and 0x0b compromise break!
        if matched_party is not None and "name_pin" in matched_party:
            npin = matched_party["name_pin"]
            pnrec, pnerr = self.resolve_name(
                npin["name"],
                chain,
                expected_owner_policy=npin["owner_policy"],
                expected_registration=npin["registration"],
                allow_unresolved_voluntary_rebind=(origin_bundle is not None or origin_bundles_by_oid is not None),
            )
            if pnerr:
                return VerifierResult("REFUSE", pnerr)
            if pnrec is not None:
                rb_err = self._verify_rebound_pin(
                    pnrec,
                    npin,
                    origin_bundle,
                    chain,
                    journal,
                    origin_bundles_by_oid=origin_bundles_by_oid,
                    forbid_ward=True,
                )
                if rb_err:
                    return VerifierResult("REFUSE", rb_err)
                if self._is_policy_compromised_at(pnrec, npin, "grant", matched_pol, chain.tip_height, chain):
                    return VerifierResult("REFUSE", "CRED_ISSUER_CLOSED")
        sp_err = _verify_0x08_spend()
        if sp_err:
            return VerifierResult("REFUSE", sp_err)
        return VerifierResult("ADMIT", None, outcome="executed", details={"termination_id": sl.object_id(tp)})

    def verify_cert_entry_proof(
        self,
        cert_proof: dict[str, Any] | None,
        stmt_env: dict[str, Any] | bytes,
        chain: ChainView,
        *,
        owner_manifest: dict[str, Any] | None = None,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        is_foreign_service: bool = False,
        device_proof: dict[str, Any] | None = None,
        expected_rp_id: str | None = None,
        private_body_bytes: bytes | None = None,
        private_body_salt_hex: str | None = None,
    ) -> VerifierResult:
        """Chain-anchored verification of depth-20 CertEntryProof + full statement signature/origin/seal check (SPEC-03 §3.1)."""
        ok_s, s_res = self._verify_object_wire(stmt_env, expected_type="seallink-statement/1")
        if not ok_s:
            return VerifierResult("REFUSE", s_res)
        sp = s_res["payload"]
        iss = sp["issuer"]
        se_res = self.verify_set_entry(
            cert_proof,
            "certs",
            iss["name"],
            chain,
            owner_manifest=owner_manifest,
            presented_manifests=presented_manifests,
            journal=journal,
            expected_registration=iss["registration"],
            expected_owner_policy=iss["owner_policy"],
            origin_bundle=origin_bundle,
            origin_bundles_by_oid=origin_bundles_by_oid,
        )
        if se_res.verdict != "ADMIT":
            return se_res
        e_res = se_res.details["entry"]
        h_res = se_res.details["head"]
        if (
            e_res["statement_kind"] != sp["statement_kind"]
            or e_res["statement_id"] != sl.object_id(sp)
            or e_res["statement_content_addr"] != sl.content_addr(s_res)
            or e_res["seq"] != sp["seq"]
        ):
            return VerifierResult("REFUSE", "MANIFEST_MISMATCH")
        st_res = self.verify_statement(
            s_res,
            chain,
            device_proof=device_proof,
            is_foreign_service=is_foreign_service,
            owner_manifest=owner_manifest,
            presented_manifests=presented_manifests,
            journal=journal,
            origin_bundle=origin_bundle,
            origin_bundles_by_oid=origin_bundles_by_oid,
            expected_rp_id=expected_rp_id,
            private_body_bytes=private_body_bytes,
            private_body_salt_hex=private_body_salt_hex,
        )
        if st_res.verdict != "ADMIT":
            return st_res
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={"statement_id": e_res["statement_id"], "merkle_root": h_res["merkle_root"]},
        )

    def verify_member_entry_proof(
        self,
        member_proof: dict[str, Any] | None,
        member_pin: dict[str, Any],
        operator_name: str,
        operator_manifest: dict[str, Any] | None,
        chain: ChainView,
        *,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
        required_depth: int | None = None,
        expected_registration: dict[str, Any] | None = None,
        expected_owner_policy: dict[str, Any] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
    ) -> VerifierResult:
        """Chain-anchored verification of depth-34 MemberEntryProof & live seal pinning member_pin to operator_manifest.sets.members (SPEC-03 §3.1)."""
        se_res = self.verify_set_entry(
            member_proof,
            "members",
            operator_name,
            chain,
            owner_manifest=operator_manifest,
            presented_manifests=presented_manifests,
            journal=journal,
            expected_registration=expected_registration,
            expected_owner_policy=expected_owner_policy,
            origin_bundle=origin_bundle,
            origin_bundles_by_oid=origin_bundles_by_oid,
            required_depth=required_depth,
        )
        if se_res.verdict != "ADMIT":
            return se_res
        e_res = se_res.details["entry"]
        if not _name_pin_equal(e_res, member_pin):
            return VerifierResult("REFUSE", "MANIFEST_MISMATCH")
        return VerifierResult("ADMIT", None, outcome="executed", details={"member_name": e_res["name"], "roles": list(e_res.get("roles", []))})

    _PRIVILEGED_STATEMENT_KINDS = frozenset({"root-rotate", "root-cancel", "migration-accept", "migration-fence"})
    _OWN_HOST_ONLY_STATEMENT_KINDS = frozenset({"config-section", "root-rotate", "root-cancel"})

    def verify_statement(
        self,
        stmt_env: dict[str, Any] | bytes,
        chain: ChainView,
        *,
        expected_policy: dict[str, Any] | None = None,
        device_proof: dict[str, Any] | None = None,
        is_foreign_service: bool = False,
        owner_manifest: dict[str, Any] | None = None,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        expected_rp_id: str | None = None,
        private_body_bytes: bytes | None = None,
        private_body_salt_hex: str | None = None,
    ) -> VerifierResult:
        """Verify seallink-statement/1 enforcing signer/ceiling/presence/foreign-verifier matrix, universal origin gate, immutable scope keys, & Decision #4 receipt_key migration statements (SPEC-03 §3.1)."""
        ok_s, s_res = self._verify_object_wire(stmt_env, expected_type="seallink-statement/1")
        if not ok_s:
            return VerifierResult("REFUSE", s_res)
        stmt_env = s_res
        sp = s_res["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or sp["network"] != self.pinned_network or sp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        if not (sp["not_before"] <= chain.now < sp["not_after"]):
            return VerifierResult("REFUSE", "INVOKE_TIME_INVALID")
        skind = sp["statement_kind"]
        # L5-M15 (SPEC-03:97, 101-102): Own-host-only statement kinds MUST be refused by foreign verifiers!
        if is_foreign_service and skind in self._OWN_HOST_ONLY_STATEMENT_KINDS:
            return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
        if (
            skind == "profile-section"
            and sp["subject"].get("visibility") == "private"
            and (private_body_bytes is not None or private_body_salt_hex is not None)
        ):
            try:
                sb = bytes.fromhex(private_body_salt_hex) if isinstance(private_body_salt_hex, str) else b""
            except ValueError:
                sb = b""
            if (
                not isinstance(private_body_bytes, bytes)
                or len(sb) != 32
                or sl.tagged_hash("seallink-clause/1", sb + private_body_bytes).hex() != sp["body_sha256"]
            ):
                return VerifierResult("REFUSE", "MANIFEST_MISMATCH")

        iss = sp["issuer"]
        has_ob = origin_bundle is not None or bool(origin_bundles_by_oid)
        nrec, nerr = self.resolve_name(
            iss["name"],
            chain,
            expected_owner_policy=iss["owner_policy"],
            expected_registration=iss["registration"],
            allow_unresolved_voluntary_rebind=has_ob,
        )
        if nerr:
            return VerifierResult("REFUSE", nerr)
        assert nrec is not None

        if "guardian_approvals" in stmt_env:
            if expected_policy is not None:
                return VerifierResult("REFUSE", "WIRE_SIGNATURE")
            gc = sp["guardian_context"]
            ob = self._pick_origin_bundle_for_oid(gc["origin_id"], origin_bundle, origin_bundles_by_oid)
            wstate, oerr = self.verify_origin_and_status(ob, chain, journal=journal)
            if oerr:
                return VerifierResult("REFUSE", oerr)
            assert wstate is not None
            wb = wstate.get("effective_binding", wstate["binding"])
            # Unify ward_name / binding mismatch -> ORIGIN_UNVERIFIED (matching verify_ward_approvals)
            if gc["ward_name"] != iss["name"] or gc["ward_name"] != wb["name"] or not _name_pin_equal(wb, iss):
                return VerifierResult("REFUSE", "ORIGIN_UNVERIFIED")
            if wstate["capacity"] != "ward":
                return VerifierResult("REFUSE", "GUARDIAN_QUORUM_UNMET")
            ok_g, gerr, _ = self.verify_ward_approvals(
                stmt_env, wstate, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
            )
            if not ok_g:
                return VerifierResult("REFUSE", gerr)
        else:
            # D17-B04: Universal origin/ward/end/rebind gate runs UNCONDITIONALLY even when expected_policy is passed!
            rb_err = self._verify_rebound_pin(
                nrec,
                iss,
                origin_bundle,
                chain,
                journal,
                origin_bundles_by_oid=origin_bundles_by_oid,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err:
                return VerifierResult("REFUSE", rb_err)
            sig_pol = stmt_env["signatures"]["policy"]
            if expected_policy is not None:
                exp_hosts_st: frozenset[str] | None = None
                if expected_policy.get("alg") in sl.FIDO2_ALGS or sig_pol.get("alg") in sl.FIDO2_ALGS:
                    eff_rp = expected_rp_id or self.expected_rp_id
                    if not eff_rp or not sl.is_valid_rp_id(eff_rp) or expected_policy.get("rp_id") != eff_rp:
                        return VerifierResult("REFUSE", "WIRE_SIGNATURE")
                    exp_hosts_st = frozenset({eff_rp})
                ok_sig, scode = sl.verify_signature_set(
                    sl.signing_digest(sp),
                    stmt_env.get("signatures", {}),
                    expected_policy=expected_policy,
                    obj_type="seallink-statement/1",
                    allowed_origins=self.allowed_fido2_origins,
                    expected_hosts=exp_hosts_st,
                )
                if not ok_sig:
                    return VerifierResult("REFUSE", scode)
            elif device_proof is not None:
                # Foreign verifiers MUST refuse ALL device-signed statements regardless of statement_kind!
                if is_foreign_service or skind in self._PRIVILEGED_STATEMENT_KINDS:
                    return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
                if len(sig_pol["pks"]) != 1 or sig_pol["m"] != 1:
                    return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
                pres_m: dict[str, dict[str, Any]] = (
                    {iss["name"]: owner_manifest} if owner_manifest is not None else dict(presented_manifests or {})
                )
                man, merr = self.resolve_manifest(iss["name"], nrec, pres_m, chain, journal, record_head=False)
                if merr:
                    return VerifierResult("REFUSE", merr)
                assert man is not None
                matched, derr = self._verify_salted_set_entry_proof(
                    device_proof,
                    set_key="devices",
                    entry_type="seallink-device-entry/1",
                    owner_name=iss["name"],
                    expected_alg=sig_pol.get("alg", "bip340"),
                    expected_key=sig_pol["pks"][0],
                    name_rec=nrec,
                    man=man,
                    chain=chain,
                    required_depth=self.operator_min_depth,
                    unpinned_err="DEVICE_UNAUTHORIZED",
                    pin_mismatch_err="MANIFEST_MISMATCH",
                    journal=journal,
                    expected_rp_id=sig_pol.get("rp_id"),
                )
                if derr:
                    return VerifierResult("REFUSE", derr)
                assert matched is not None
                if skind == "config-section":
                    if matched["ceiling"] < 2:
                        return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
                elif matched["ceiling"] < 1:
                    return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
                # D17-B13 / D18-H01: Enforce explicit expected_rp_id + exact origin host (never clear expected_hosts when allowed_fido2_origins is non-empty)!
                if sig_pol.get("alg") in sl.FIDO2_ALGS or matched.get("alg") in sl.FIDO2_ALGS:
                    eff_rp = expected_rp_id or self.expected_rp_id
                    ok_fs, fscode = (
                        sl.verify_signature_set(
                            sl.signing_digest(sp),
                            stmt_env["signatures"],
                            expected_policy={"alg": matched["alg"], "m": 1, "pks": [matched["key"]], "rp_id": eff_rp},
                            obj_type="seallink-statement/1",
                            required_presence=matched.get("presence"),
                            allowed_origins=self.allowed_fido2_origins,
                            expected_hosts=frozenset({eff_rp}),
                        )
                        if (eff_rp and sl.is_valid_rp_id(eff_rp) and matched.get("rp_id") == eff_rp)
                        else (False, "WIRE_SIGNATURE")
                    )
                    if not ok_fs:
                        return VerifierResult("REFUSE", fscode)
                mh_err = self._commit_manifest_head(iss["name"], nrec, man, chain, journal)
                if mh_err:
                    return VerifierResult("REFUSE", mh_err)
            elif skind in ("migration-accept", "migration-fence"):
                # Decision #4 (L3-25 / L5-M12 / D18-B09): BOTH migration-accept and migration-fence MUST be signed by issuer's service.receipt_key; commit manifest-head AFTER auth!
                pres_m_mig: dict[str, dict[str, Any]] = (
                    {iss["name"]: owner_manifest} if owner_manifest is not None else dict(presented_manifests or {})
                )
                man_mig, merr_mig = self.resolve_manifest(iss["name"], nrec, pres_m_mig, chain, journal, record_head=False)
                if merr_mig:
                    return VerifierResult("REFUSE", merr_mig)
                assert man_mig is not None
                svc_rkey = man_mig.get("service", {}).get("receipt_key")
                ok_sig, scode = (
                    sl.verify_signature_set(
                        sl.signing_digest(sp),
                        stmt_env["signatures"],
                        expected_policy={"m": 1, "pks": [svc_rkey]},
                        obj_type="seallink-statement/1",
                    )
                    if isinstance(svc_rkey, str)
                    else (False, "WIRE_SIGNATURE")
                )
                if not ok_sig:
                    return VerifierResult("REFUSE", scode)
                mh_err_mig = self._commit_manifest_head(iss["name"], nrec, man_mig, chain, journal)
                if mh_err_mig:
                    return VerifierResult("REFUSE", mh_err_mig)
            else:
                # Default: verify against issuer's live BIP-340 link.grant policy (+ 0x0b compromise cutoff)
                if "alg" in sig_pol:
                    return VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
                rpol, rerr = self.resolve_role_policy(nrec, "grant", sig_pol)
                if rerr:
                    return VerifierResult("REFUSE", rerr)
                assert rpol is not None
                if self._is_policy_compromised_at(nrec, iss, "grant", rpol, chain.tip_height, chain):
                    return VerifierResult("REFUSE", "CRED_ISSUER_CLOSED")
                ok_sig, scode = sl.verify_signature_set(
                    sl.signing_digest(sp), stmt_env["signatures"], expected_policy=rpol, obj_type="seallink-statement/1"
                )
                if not ok_sig:
                    return VerifierResult("REFUSE", scode)
        if "seal" in sp:
            st_seal_subj = {"outpoint": {"txid": sp["seal"]["txid"], "vout": sp["seal"]["vout"]}, "subject_kind": "seal"}
            if journal is not None and journal.lookup_closure(st_seal_subj) is not None:
                return VerifierResult("REFUSE", "SEAL_SPENT")
            _, serr, _ = self.evaluate_seal(
                sp["seal"],
                chain,
                required_depth=self.operator_min_depth,
                journal=journal,
                closure_subject=st_seal_subj,
            )
            if serr:
                return VerifierResult("REFUSE", serr)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            details={
                "statement_id": sl.object_id(sp),
                "kind": skind,
                "subject_scope_key": _statement_subject_scope_key(sp),
            },
        )

    # ------------------------------------------------------------------
    # SPEC-06 §4 Deterministic 12-Step Two-Phase Invocation Admission Pipeline
    # ------------------------------------------------------------------

    @staticmethod
    def _capability_narrows(ccap: dict[str, Any], pcap: dict[str, Any]) -> bool:
        """Check SL-WIRE-017 mechanical capability attenuation (ccap <= pcap)."""
        if ccap["action"] != pcap["action"] or ccap["target"] != pcap["target"]:
            return False
        for pk_name, ppred in pcap.get("where", {}).items():
            cpred = ccap.get("where", {}).get(pk_name)
            if cpred is None or not sl.narrows_predicate(cpred, ppred):
                return False
        p_quotas = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in pcap.get("quotas", [])}
        c_quotas = {(q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"]) for q in ccap.get("quotas", [])}
        return all(k in c_quotas and c_quotas[k] <= v for k, v in p_quotas.items())

    @staticmethod
    def _party_matches_actor(
        party: dict[str, Any],
        actor_pin: dict[str, Any],
        *,
        is_recipient: bool = False,
        actor_origin_id: str | None = None,
    ) -> bool:
        """Check whether a grant issuer or recipient corresponds to a party in contract.parties[] (D-5)."""
        if not is_recipient:
            # Root grant issuer has {name, registration, owner_policy} (and optional ward origin_id)
            if "ward_origin_id" in party and actor_origin_id is not None and party["ward_origin_id"] == actor_origin_id:
                return True
            if "name_pin" in party:
                return _name_pin_equal(party["name_pin"], actor_pin)
            return "signing_policy" in party and "role_policy" in actor_pin and _normalize_policy(party["signing_policy"]) == _normalize_policy(actor_pin["role_policy"])
        # Leaf grant recipient has mode: key | name | group
        rmode = actor_pin.get("mode")
        if rmode == "name":
            return "name_pin" in party and _name_pin_equal(party["name_pin"], actor_pin)
        if rmode == "key":
            return (
                "alg" not in actor_pin
                and "signing_policy" in party
                and _normalize_policy(party["signing_policy"]) == {"m": 1, "pks": [actor_pin["key"]]}
            )
        return rmode == "group" and "signing_policy" in party and _normalize_policy(party["signing_policy"]) == _normalize_policy(actor_pin["threshold"])

    @staticmethod
    def _party_identity_key(party: dict[str, Any]) -> str:
        """Canonical identity key for enforcing distinct contract parties (D-5 / R2-15)."""
        if "ward_origin_id" in party:
            return f"ward:{party['ward_origin_id']}"
        if "name_pin" in party:
            np = party["name_pin"]
            return f"name:{np['name']}:{_outpoint_key(np['registration'])}"
        if "signing_policy" in party:
            return f"pol:{sl.jcs_encode(_normalize_policy(party['signing_policy'])).decode('utf-8')}"
        return f"id:{party.get('party_id', '')}"

    def _check_target_authority(
        self,
        target_str: str,
        act_meta: dict[str, Any],
        iss_pin: dict[str, Any],
        nrec: dict[str, Any],
        leaf_gp: dict[str, Any],
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        *,
        wstate: dict[str, Any] | None = None,
        ward_details: dict[str, Any] | None = None,
    ) -> str | None:
        """Enforce fail-closed target authority & concrete-executor provider binding (B-1, B-3, D17-H07, L5-L09)."""
        t_regex = act_meta.get("target_pattern") or act_meta.get("target_regex")
        if t_regex and not re.match(t_regex, target_str):
            return "GRANT_TARGET_UNAUTHORIZED"
        t_auth = act_meta.get("target_authority")
        if t_auth == "mailbox_owner":
            rest = target_str[len("mailbox:") :]
            m_owner, m_label = rest.rsplit(":", 1)
            # L5-L09: executor_ref grants MUST match target mailbox label!
            if "executor_ref" in leaf_gp and leaf_gp["executor_ref"].get("label") != m_label:
                return "GRANT_TARGET_UNAUTHORIZED"
            exec_pin = executor_cfg.get("pin")
            is_self_hosted = (
                bool(executor_cfg.get("self_hosted"))
                and isinstance(exec_pin, dict)
                and _name_pin_equal(iss_pin, exec_pin)
            )
            # D17-H07 / L5-H01: Hosted mailboxes MUST bind to provisioned (name, registration) or origin_id (zero bare-spelling takeover!)
            mb_bindings = executor_cfg.get("mailbox_bindings")
            if isinstance(mb_bindings, dict):
                mb_bind = mb_bindings.get(target_str)
                if not isinstance(mb_bind, dict):
                    return "GRANT_TARGET_UNAUTHORIZED"
                mb_oid = mb_bind.get("origin_id")
                if mb_oid is not None:
                    if wstate is None or wstate.get("origin_id") != mb_oid:
                        return "GRANT_TARGET_UNAUTHORIZED"
                else:
                    if iss_pin["name"] != m_owner or not _same_actor_reg(iss_pin, mb_bind):
                        return "GRANT_TARGET_UNAUTHORIZED"
            else:
                if not is_self_hosted or iss_pin["name"] != m_owner:
                    return "GRANT_TARGET_UNAUTHORIZED"
            # G7-08 / M-7: Concrete-executor mailbox grants MUST verify holder manifest provider binding using full NamePin
            if "executor_ref" not in leaf_gp and not is_self_hosted:
                bound = False
                if isinstance(exec_pin, dict):
                    o_man, o_merr = self.resolve_manifest(iss_pin["name"], nrec, bundle.get("manifests", {}), chain, journal)
                    if o_merr is not None or o_man is None:
                        return "SERVICE_PROVIDER_UNBOUND" if o_merr == "MANIFEST_UNAVAILABLE" else (o_merr or "SERVICE_PROVIDER_UNBOUND")
                    bound = any(
                        p.get("service_type") == "mail"
                        and p.get("label") == m_label
                        and isinstance(p.get("provider"), dict)
                        and _name_pin_equal(p["provider"], exec_pin)
                        for p in o_man.get("providers", [])
                    )
                if not bound:
                    return "SERVICE_PROVIDER_UNBOUND"
        elif t_auth in ("station_host", "station_host_and_contract"):
            rest = target_str[len("station:") :]
            s_host, s_slot = rest.rsplit(":", 1)
            # G7-01 / M-7: Fail-closed station slot authority! Strict full NamePin ONLY (zero bare string fallbacks)!
            station_bindings = executor_cfg.get("station_slot_bindings")
            if isinstance(station_bindings, dict):
                raw_pins = station_bindings.get(target_str) or station_bindings.get(s_slot) or []
                pins = [raw_pins] if isinstance(raw_pins, dict) else (raw_pins if isinstance(raw_pins, list) else [])
                slot_ok = any(_name_pin_equal(iss_pin, p) for p in pins if isinstance(p, dict))
            else:
                host_pin = executor_cfg.get("pin")
                slot_ok = isinstance(host_pin, dict) and _name_pin_equal(iss_pin, host_pin)
            if s_host != executor_cfg["name"] or not slot_ok:
                return "GRANT_TARGET_UNAUTHORIZED"
        elif t_auth in ("pinned_ward", "ward_origin"):
            # B-3: Mandatory pinned_ward_origin_id, ward capacity, and target == ward:<pinned_oid>!
            pinned_oid = executor_cfg.get("pinned_ward_origin_id")
            if not pinned_oid:
                return "ORIGIN_UNVERIFIED"
            if not ward_details or wstate is None or wstate.get("capacity") != "ward":
                return "WARD_AUTONOMOUS_FORBIDDEN"
            if target_str != f"ward:{pinned_oid}" or wstate["origin_id"] != pinned_oid:
                return "GRANT_TARGET_UNAUTHORIZED"
        return None

    def _verify_named_recipient_auth(
        self,
        rcpt_spec: dict[str, Any],
        signed_env: dict[str, Any],
        obj_type: str,
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        *,
        executor_cfg: dict[str, Any] | None = None,
    ) -> tuple[bool, str | None]:
        """Authenticate recipient.mode == 'name' via universal origin gate + sets.auth AuthEntryProof + explicit FIDO2 RP binding (D17-B04, D17-B13, L1-23)."""
        r_ob = bundle.get("recipient_origin_bundle") or bundle.get("origin_bundle")
        r_obs = bundle.get("origin_bundles_by_oid")
        r_nrec, r_nerr = self.resolve_name(
            rcpt_spec["name"],
            chain,
            expected_owner_policy=rcpt_spec["owner_policy"],
            expected_registration=rcpt_spec["registration"],
            allow_unresolved_voluntary_rebind=(r_ob is not None or bool(r_obs)),
        )
        if r_nerr:
            return False, r_nerr
        assert r_nrec is not None
        # D17-B04 / L3-01: Unconditional universal origin / ward / SUBJECT_ENDED / 0x0c gate!
        rb_err_r = self._verify_rebound_pin(
            r_nrec,
            rcpt_spec,
            r_ob,
            chain,
            journal,
            origin_bundles_by_oid=r_obs,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err_r:
            return False, rb_err_r
        pres_m: dict[str, Any] = dict(bundle.get("manifests") or {})
        if bundle.get("recipient_manifest") is not None:
            pres_m[rcpt_spec["name"]] = bundle["recipient_manifest"]
        r_man, r_merr = self.resolve_manifest(rcpt_spec["name"], r_nrec, pres_m, chain, journal, record_head=False)
        if r_merr:
            return False, r_merr
        assert r_man is not None
        sig_pol = signed_env.get("signatures", {}).get("policy", {})
        if not isinstance(sig_pol, dict) or sig_pol.get("m") != 1 or len(sig_pol.get("pks", [])) != 1:
            return False, "WIRE_SIGNATURE"
        matched, derr = self._verify_salted_set_entry_proof(
            bundle.get("recipient_auth_proof"),
            set_key="auth",
            entry_type="seallink-auth-entry/1",
            owner_name=rcpt_spec["name"],
            expected_alg=sig_pol.get("alg", "bip340"),
            expected_key=sig_pol["pks"][0],
            name_rec=r_nrec,
            man=r_man,
            chain=chain,
            required_depth=self.operator_min_depth,
            unpinned_err="AUTH_KEY_UNPINNED",
            pin_mismatch_err="MANIFEST_MISMATCH",
            journal=journal,
            expected_rp_id=sig_pol.get("rp_id"),
        )
        if derr:
            return False, derr
        assert matched is not None
        # D17-B13 / D18-H01: Bind FIDO2 rp_id & exact origin host strictly (never clear expected_hosts when allowed_fido2_origins is non-empty)!
        exp_hosts_nr: frozenset[str] | None = None
        eff_origins = (
            frozenset(executor_cfg["allowed_fido2_origins"])
            if (isinstance(executor_cfg, dict) and executor_cfg.get("allowed_fido2_origins") is not None)
            else self.allowed_fido2_origins
        )
        if matched.get("alg") in sl.FIDO2_ALGS or sig_pol.get("alg") in sl.FIDO2_ALGS:
            exp_rp = (executor_cfg.get("expected_rp_id") if isinstance(executor_cfg, dict) else None) or self.expected_rp_id
            if not exp_rp or not sl.is_valid_rp_id(exp_rp) or matched.get("rp_id") != exp_rp:
                return False, "WIRE_SIGNATURE"
            exp_hosts_nr = frozenset({exp_rp})
        req_min_pres = rcpt_spec.get("min_presence")
        entry_pres = matched.get("presence")
        if req_min_pres is not None and _PRESENCE_RANK.get(entry_pres, 0) < _PRESENCE_RANK[req_min_pres]:
            return False, "WIRE_SIGNATURE"
        exp_pol: dict[str, Any] = {"m": 1, "pks": [matched["key"]]}
        if "alg" in matched:
            exp_pol["alg"] = matched["alg"]
        if "rp_id" in matched:
            exp_pol["rp_id"] = matched["rp_id"]
        ok_sig_nr, scode_nr = sl.verify_signature_set(
            sl.signing_digest(signed_env["payload"]),
            signed_env["signatures"],
            expected_policy=exp_pol,
            obj_type=obj_type,
            required_presence=entry_pres,
            allowed_origins=eff_origins,
            expected_hosts=exp_hosts_nr,
        )
        if not ok_sig_nr:
            return False, scode_nr
        mh_err_nr = self._commit_manifest_head(rcpt_spec["name"], r_nrec, r_man, chain, journal)
        if mh_err_nr:
            return False, mh_err_nr
        return True, None

    def admit_and_reserve(
        self,
        inv_env: dict[str, Any] | bytes,
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        *,
        use_txid: str | None = None,
        raw_message_bytes: bytes | None = None,
        actual_message_meta: dict[str, Any] | None = None,
    ) -> VerifierResult:
        """Phase 1 of SPEC-06 §4: deterministic 12-step admission + ONE atomic `reservation` journal entry."""
        # Step 1: Invocation wire + Draft 2020-12 closed schema + profile action args schema check
        ok_w, res_w = self._verify_object_wire(inv_env, expected_type="seallink-invocation/1")
        if not ok_w:
            return VerifierResult("REFUSE", res_w)
        inv_env = res_w
        inv_p = res_w["payload"]
        inv_id = sl.object_id(inv_p)
        inv_caddr = sl.content_addr(inv_env)

        # Step 2: Early local request checks (pre-chain)
        if self.binding_profile is None or inv_p["network"] != self.pinned_network or inv_p["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        now = chain.now
        if not (inv_p["iat"] <= now < inv_p["exp"]):
            return VerifierResult("REFUSE", "INVOKE_TIME_INVALID")
        if inv_p["executor"]["name"] != executor_cfg.get("name") or inv_p["executor"]["key"] != executor_cfg.get("key"):
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")

        # Step 3a: Presented bundle wire validation (grants, optional contracts, optional manifests — PRE-CHAIN, L3-45)
        bundle_norm: dict[str, Any] = dict(bundle)
        grants_by_id: dict[str, dict[str, Any]] = {}
        for g in bundle.get("grants", []):
            ok_g, res_g = self._verify_object_wire(g, expected_type="seallink-grant/1")
            if not ok_g:
                return VerifierResult("REFUSE", res_g)
            gp_chk = res_g["payload"]
            if gp_chk["network"] != self.pinned_network or gp_chk["genesis"] != self.pinned_genesis:
                return VerifierResult("REFUSE", "CHAIN_MISMATCH")
            grants_by_id[sl.object_id(gp_chk)] = res_g
        if bundle.get("contract") is not None:
            ok_cb, res_cb = self._verify_object_wire(bundle["contract"], expected_type="seallink-contract/1")
            if not ok_cb:
                return VerifierResult("REFUSE", res_cb)
            bundle_norm["contract"] = res_cb
        if bundle.get("framework_contract") is not None:
            ok_fb, res_fb = self._verify_object_wire(bundle["framework_contract"], expected_type="seallink-contract/1")
            if not ok_fb:
                return VerifierResult("REFUSE", res_fb)
            bundle_norm["framework_contract"] = res_fb
        if bundle.get("recipient_manifest") is not None:
            ok_rm, res_rm = self._verify_object_wire(bundle["recipient_manifest"], expected_type="seallink-manifest/1")
            if not ok_rm:
                return VerifierResult("REFUSE", res_rm)
            bundle_norm["recipient_manifest"] = res_rm
        if bundle.get("manifests") is not None:
            if not isinstance(bundle["manifests"], dict):
                return VerifierResult("REFUSE", "WIRE_JSON")
            norm_mans: dict[str, dict[str, Any]] = {}
            for mk, mv in bundle["manifests"].items():
                ok_mv, res_mv = self._verify_object_wire(mv, expected_type="seallink-manifest/1")
                if not ok_mv:
                    return VerifierResult("REFUSE", res_mv)
                norm_mans[mk] = res_mv
            bundle_norm["manifests"] = norm_mans

        ppath = inv_p["proof_path"]
        root_gid = ppath[0]["grant_id"]
        leaf_gid = ppath[-1]["grant_id"]
        if root_gid not in grants_by_id or leaf_gid not in grants_by_id:
            return VerifierResult("REFUSE", "WIRE_MEMBER")
        root_grant = grants_by_id[root_gid]
        leaf_grant = grants_by_id[leaf_gid]
        root_gp = root_grant["payload"]
        leaf_gp = leaf_grant["payload"]
        if "issuer" not in root_gp:
            return VerifierResult("REFUSE", "GRANT_NOT_DELEGABLE")

        # Step 4: Consistent chain observation (resolve action profile from registry/actions.json + optional local overrides)
        action = inv_p["action"]
        local_action_profiles = executor_cfg.get("action_profiles") or {}
        act_meta = ACTION_PROFILES.get(action) or local_action_profiles.get(action)
        risk_cls = act_meta["risk_class"] if act_meta is not None else 1
        obs_err = self.check_chain_observation(chain, risk_class=risk_cls)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)

        # Step 5: Journal continuity & chain binding (STRICTLY BEFORE any recipient auth or replay/cache read — Blind Spot #2, L3-30, L4-10!)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)

        # Step 5.5: Unified recipient authentication for ALL modes (key, group, AND name) BEFORE replay/cache lookup (Blind Spot #2!)
        rcpt_spec = leaf_gp["recipient"]
        eff_origins = (
            frozenset(executor_cfg["allowed_fido2_origins"])
            if executor_cfg.get("allowed_fido2_origins") is not None
            else self.allowed_fido2_origins
        )
        if rcpt_spec["mode"] in ("key", "group"):
            exp_rpol, req_rpres = _recipient_expected_policy(rcpt_spec)
            exp_hosts_kg: frozenset[str] | None = None
            # D17-B13 / Blind Spot #3: Bind FIDO2 rp_id & exact origin host to explicit local expected_rp_id!
            if exp_rpol.get("alg") in sl.FIDO2_ALGS or any(
                isinstance(s, dict) and s.get("alg") in sl.FIDO2_ALGS
                for s in inv_env.get("signatures", {}).get("sigs", [])
            ):
                exp_rp = executor_cfg.get("expected_rp_id") or self.expected_rp_id
                if not exp_rp or not sl.is_valid_rp_id(exp_rp) or exp_rpol.get("rp_id") != exp_rp:
                    return VerifierResult("REFUSE", "WIRE_SIGNATURE")
                exp_hosts_kg = frozenset({exp_rp})
            ok_r, rcode = sl.verify_signature_set(
                sl.signing_digest(inv_p),
                inv_env["signatures"],
                expected_policy=exp_rpol,
                obj_type="seallink-invocation/1",
                required_presence=req_rpres,
                allowed_origins=eff_origins,
                expected_hosts=exp_hosts_kg,
            )
            if not ok_r:
                return VerifierResult("REFUSE", rcode)
        elif rcpt_spec["mode"] == "name":
            ok_rsig, rscode = self._verify_named_recipient_auth(
                rcpt_spec, inv_env, "seallink-invocation/1", bundle_norm, chain, journal, executor_cfg=executor_cfg
            )
            if not ok_rsig:
                return VerifierResult("REFUSE", rscode)

        # Step 5.6: Unified local replay & crash-recovery lookup for ALL modes BEFORE Steps 6-10 (Blind Spot #2, L3-31, L5-M07, L5-L11!)
        # Check unsettled reservations BEFORE cached receipts so unreconciled `uncertain` ALWAYS returns UNCERTAIN!
        if inv_id in journal.unsettled_reservations:
            unsettled_rec = journal.unsettled_reservations[inv_id]
            return VerifierResult(
                "UNCERTAIN",
                None,
                outcome="uncertain",
                details={
                    "reservation_retained": True,
                    "zero_second_effect": True,
                    "unsettled_count": len(unsettled_rec.get("reservations", [])),
                },
            )
        if inv_id in journal.receipts:
            cached = journal.receipts[inv_id]
            return VerifierResult(
                "ADMIT",
                None,
                outcome=cached["payload"]["outcome"],
                cached_receipt_content_addr=sl.content_addr(cached),
                details={"cached_receipt": True},
            )
        # Terminal settlement committed but receipt blob missing -> NEVER re-execute!
        if inv_id in journal.terminal_invocations:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
        # L5-L11: Nonce scoped per (leaf_grant_id, nonce) (+ legacy bare nonce fallback for pre-seeded journals)
        n_key = (leaf_gid, inv_p["nonce"])
        if (n_key in journal.nonces and journal.nonces[n_key] != inv_id) or (
            inv_p["nonce"] in journal.nonces and journal.nonces[inv_p["nonce"]] != inv_id
        ):
            return VerifierResult("REFUSE", "INVOKE_REPLAY")

        # Step 6..10d via unified backing-grant verification helper (shared with verify_session_open)
        ok_bg, err_bg, bg = self._verify_backing_grant_chain(
            ppath=ppath,
            grants_by_id=grants_by_id,
            bundle=bundle_norm,
            chain=chain,
            journal=journal,
            executor_cfg=executor_cfg,
            local_action_profiles=local_action_profiles,
            act_meta=act_meta,
            inv_action=action,
            inv_arguments=inv_p["arguments"],
            inv_caddr=inv_caddr,
            use_txid=use_txid,
            for_session_open=False,
        )
        if not ok_bg:
            assert err_bg is not None
            return err_bg
        iss_pin = bg["iss_pin"]
        nrec = bg["nrec"]
        wstate = bg["wstate"]
        ward_details = bg["ward_details"]
        matched_parent_template = bg["matched_parent_template"]
        journal_writes = bg["journal_writes"]
        resolved_use_txid = bg.get("resolved_use_txid") or use_txid

        # Step 11b: Action registered, supported by executor, and present in capabilities
        action_caps = [c for c in leaf_gp["capabilities"] if c["action"] == action]
        if act_meta is None or (executor_cfg.get("actions") is not None and action not in executor_cfg["actions"]) or not action_caps:
            return VerifierResult("REFUSE", "INVOKE_ACTION_DENIED")

        # Step 11c: Mechanical effect text ban across EVERY grant in proof_path (root AND leaf, L3-48)
        if act_meta.get("mechanical", True) and any("terms_text" in grants_by_id[pe["grant_id"]]["payload"] for pe in ppath):
            return VerifierResult("REFUSE", "GRANT_TEXT_FORBIDDEN")

        # Step 11d: Target Authority Verification
        target_str = inv_p["target"]
        t_err = self._check_target_authority(
            target_str,
            act_meta,
            iss_pin,
            nrec,
            leaf_gp,
            bundle_norm,
            chain,
            journal,
            executor_cfg,
            wstate=wstate,
            ward_details=ward_details,
        )
        if t_err is not None:
            return VerifierResult("REFUSE", t_err)

        # Step 11e: Target match, 7-predicate where evaluation, and profile server-side checks
        matched_cap = None
        for cap in action_caps:
            if cap["target"] != target_str:
                continue
            if self._match_capability_where(action, cap, inv_p["arguments"], actual_message_meta):
                matched_cap = cap
                break
        if matched_cap is None:
            return VerifierResult("REFUSE", "INVOKE_CONSTRAINT_FAILED")

        frame_details: dict[str, Any] = dict(ward_details)
        if action == "agent/guardian-message":
            args = inv_p["arguments"]
            pinned_oid = executor_cfg["pinned_ward_origin_id"]
            if args["origin_id"] != pinned_oid or args["subject_ward_name"] != iss_pin["name"]:
                return VerifierResult("REFUSE", "INVOKE_CONSTRAINT_FAILED")
            if args["revision"] != ward_details.get("verified_revision"):
                return VerifierResult("REFUSE", "GUARDIAN_QUORUM_UNMET")
            if raw_message_bytes is None or sl.sha256(raw_message_bytes).hex() != args["message_sha256"]:
                return VerifierResult("REFUSE", "INVOKE_CONSTRAINT_FAILED")
            authority_frame = {
                "channel": args["channel"],
                "grant_id": leaf_gid,
                "invocation_id": inv_id,
                "message_sha256": args["message_sha256"],
                "origin_id": pinned_oid,
                "recorded_at": chain.now,
                "revision": args["revision"],
                "subject_ward_name": args["subject_ward_name"],
                "verified_guardians": list(ward_details["verified_guardians"]),
                "verified_slots": list(ward_details["verified_slots"]),
            }
            frame_details["authority_frame"] = authority_frame
            frame_details["frame_sha256"] = sl.sha256(sl.jcs_encode(authority_frame)).hex()

        # Step 12: Pre-effect recheck (unified decision clock) & ONE atomic Phase-1 `reservation` entry
        rb_err = self.check_rebracket(chain, risk_class=act_meta["risk_class"])
        if rb_err:
            return VerifierResult("REFUSE", rb_err)
        decision_now = self._decision_now(chain)
        if not (inv_p["iat"] <= decision_now < inv_p["exp"]):
            return VerifierResult("REFUSE", "INVOKE_TIME_INVALID")

        quotas = matched_cap.get("quotas", [])
        # D18-H02: Build parent template row caps strictly from pcaps satisfying _capability_narrows(matched_cap, pcap)!
        parent_row_caps: dict[tuple[str, str, str, str], int] = {}
        if len(ppath) == 2 and matched_parent_template is not None:
            for pcap in matched_parent_template.get("capabilities", []):
                if self._capability_narrows(matched_cap, pcap):
                    for pq in pcap.get("quotas", []):
                        pk_t = (pq["kind"], pq["resource"], pq["unit"], pq["window"])
                        parent_row_caps[pk_t] = max(parent_row_caps.get(pk_t, 0), int(pq["max"]))

        # Enforce mandatory profile quotas from registry/actions.json INCLUDING exact resource == target
        # AND on depth-2 parent template row caps (D17-H01: never let missing template quota become unbounded!)
        for rq in act_meta.get("required_quotas", []):
            exp_res = target_str if rq.get("resource") == "{target}" else rq.get("resource")
            has_req = any(
                q.get("kind") == rq["kind"]
                and q.get("unit") == rq["unit"]
                and (exp_res is None or q.get("resource") == exp_res)
                for q in quotas
            )
            if not has_req:
                return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
            if len(ppath) == 2:
                has_req_parent = any(
                    pk[0] == rq["kind"]
                    and pk[2] == rq["unit"]
                    and (exp_res is None or pk[1] == exp_res)
                    for pk in parent_row_caps
                )
                if not has_req_parent:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")

        # L5-M06: For a delegating root invoked directly (depth 1), delegate.pools[] are reserved for rows,
        # so direct root invocation ceiling is strictly max(0, root_cap(q) - pool_max(q)) (whole-parent aggregate <= root_cap)!
        delegate_pool_reserved: dict[tuple[str, str, str, str], int] = {}
        if len(ppath) == 1 and "delegate" in leaf_gp:
            ok_r85_d, _ = sl.check_whole_parent_budget_r85(leaf_gp["delegate"], parent_capabilities=leaf_gp["capabilities"])
            if not ok_r85_d:
                return VerifierResult("REFUSE", "GRANT_CHILD_WIDER")
            for pq_d in leaf_gp["delegate"].get("pools", []):
                pk_d = (pq_d["kind"], pq_d["resource"], pq_d["unit"], pq_d["window"])
                delegate_pool_reserved[pk_d] = int(pq_d["max"])

        # Validate ALL accounts & quotas BEFORE mutating journal or watermarks (atomic batch!)
        # L3-49: Global Pass 1 checks ALL seconds:* clock watermarks BEFORE ceiling checks for deterministic refusal precedence!
        watermark_updates: dict[tuple[str, str, str, str], int] = {}
        for q in quotas:
            qkey = (q["kind"], q["resource"], q["unit"], q["window"])
            if q["window"].startswith("seconds:"):
                wm = journal.quota_watermarks.get(qkey, 0)
                if decision_now < wm:
                    return VerifierResult("REFUSE", "QUOTA_CLOCK_REGRESSION")
                watermark_updates[qkey] = decision_now

        pending_ops: list[dict[str, Any]] = []
        planned_usage_delta: dict[tuple[str, tuple[str, str, str, str], str], int] = {}

        for q in quotas:
            qkey = (q["kind"], q["resource"], q["unit"], q["window"])
            if q["window"].startswith("seconds:"):
                sec_s = int(q["window"].split(":", 1)[1])
                own_bucket = f"sec:{(decision_now // sec_s) * sec_s}"
                row_bucket = own_bucket
            elif q["window"].startswith("blocks:"):
                blk_n = int(q["window"].split(":", 1)[1])
                k_own = (chain.tip_height - leaf_gp["not_before_height"]) // blk_n
                own_bucket = f"blk:{leaf_gp['not_before_height'] + k_own * blk_n}"
                k_row = (chain.tip_height - root_gp["not_before_height"]) // blk_n
                row_bucket = f"blk:{root_gp['not_before_height'] + k_row * blk_n}"
            else:
                own_bucket = "term"
                row_bucket = "term"

            try:
                reserve_amt, _ = compute_quota_debit(
                    action, inv_p["arguments"], q, actual_message_meta=actual_message_meta
                )
            except ValueError as exc:
                return VerifierResult("REFUSE", str(exc))
            own_ceiling = max(0, int(q["max"]) - delegate_pool_reserved.get(qkey, 0))
            account_targets: list[tuple[str, str, int | None, int, str]] = [
                ("own", leaf_gid, None, own_ceiling, own_bucket)
            ]
            if len(ppath) == 2 and qkey in parent_row_caps:
                # D17-H01: Strictly use parent_row_caps[qkey] (NEVER fall back to child's int(q["max"])!)
                account_targets.append(("row", root_gid, int(leaf_gp["parent"]["ordinal"]), parent_row_caps[qkey], row_bucket))

            for acct, gid_acct, row_ord, ceiling, bucket_id in account_targets:
                scope = f"row:{gid_acct}:{row_ord}" if acct == "row" else f"{acct}:{gid_acct}"
                bkey = (scope, qkey, bucket_id)
                used = journal.quotas_used.get(bkey, 0) + planned_usage_delta.get(bkey, 0)
                if ceiling == 0 or used + reserve_amt > ceiling:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
                planned_usage_delta[bkey] = planned_usage_delta.get(bkey, 0) + reserve_amt
                pending_ops.append({
                    "account": acct,
                    "grant_id": gid_acct,
                    "row_ordinal": row_ord,
                    "quota": q,
                    "bucket_id": bucket_id,
                    "reserve": reserve_amt,
                })

        j_err2 = self._check_journal(journal)
        if j_err2:
            return VerifierResult("REFUSE", j_err2)

        # Commit ONE single atomic `reservation` entry binding invocation_id, nonce, and ALL reservations[] (empty [] if quota-free)!
        res_lines: list[dict[str, Any]] = []
        for op_rec in pending_ops:
            q = op_rec["quota"]
            ln: dict[str, Any] = {
                "account": op_rec["account"],
                "amount": str(op_rec["reserve"]),
                "bucket_id": op_rec["bucket_id"],
                "grant_id": op_rec["grant_id"],
                "quota_kind": q["kind"],
                "resource": q["resource"],
                "unit": q["unit"],
                "window": q["window"],
            }
            if op_rec["row_ordinal"] is not None:
                ln["row_ordinal"] = op_rec["row_ordinal"]
            res_lines.append(ln)

        res_body: dict[str, Any] = {
            "action": action,
            "expires_at": inv_p["exp"],
            "grant_id": leaf_gid,
            "invocation_id": inv_id,
            "nonce": inv_p["nonce"],
            "recorded_at": decision_now,
            "reservations": res_lines,
        }
        if leaf_gp["revocation"].get("kind") == "single_use":
            res_body["single_use"] = True
            res_body["use_txid"] = resolved_use_txid
        jw_res, j_aerr = _append_journal_checked(journal, "reservation", res_body)
        if j_aerr is not None:
            return VerifierResult("REFUSE", j_aerr)
        assert jw_res is not None
        for wk, wv in watermark_updates.items():
            journal.quota_watermarks[wk] = max(journal.quota_watermarks.get(wk, 0), wv)
        journal_writes.append(jw_res)

        frame_details.update({
            "action": action,
            "grant_id": leaf_gid,
            "invocation_id": inv_id,
            "recorded_at": decision_now,
            "reserved_ops": pending_ops,
            "single_use": (leaf_gp["revocation"].get("kind") == "single_use"),
            "tip_height": chain.tip_height,
            "use_txid": resolved_use_txid,
        })
        return VerifierResult("ADMIT", None, outcome="reserved", journal_writes=journal_writes, details=frame_details)

    @staticmethod
    def _match_capability_where(
        action: str,
        cap: dict[str, Any],
        arguments: dict[str, Any],
        actual_message_meta: dict[str, Any] | None = None,
    ) -> bool:
        """Evaluate all 7-predicate `where` constraints + mandatory server-side mail/read metadata checks (H-9, H-15, L3-22)."""
        for arg_k, pred in cap.get("where", {}).items():
            if action == "mail/read" and arg_k in ("sender_domain", "max_bytes", "folder"):
                if arg_k == "folder":
                    if arg_k not in arguments or not sl.match_predicate(pred, arguments[arg_k]):
                        return False
                meta_key = (
                    "size_bytes"
                    if (arg_k == "max_bytes" and actual_message_meta is not None and "size_bytes" in actual_message_meta)
                    else arg_k
                )
                if actual_message_meta is None or meta_key not in actual_message_meta:
                    return False
                if not sl.match_predicate(pred, actual_message_meta[meta_key]):
                    return False
                # L3-22: When arguments["max_bytes"] is provided on mail/read, validate it against BOTH predicate AND actual size_bytes!
                if arg_k == "max_bytes" and "max_bytes" in arguments and arguments["max_bytes"] is not None:
                    arg_mb = arguments["max_bytes"]
                    if not sl.match_predicate(pred, arg_mb):
                        return False
                    if "size_bytes" in actual_message_meta:
                        act_sz = actual_message_meta["size_bytes"]
                        if (
                            not (isinstance(arg_mb, str) and sl.UINT64_STR_RE.fullmatch(arg_mb))
                            or isinstance(act_sz, bool)
                            or not isinstance(act_sz, int)
                            or int(arg_mb) < act_sz
                        ):
                            return False
                continue
            if arg_k not in arguments:
                return False
            if not sl.match_predicate(pred, arguments[arg_k]):
                return False
            if actual_message_meta is not None and arg_k in actual_message_meta:
                if not sl.match_predicate(pred, actual_message_meta[arg_k]):
                    return False
        return True

    def _evaluate_contract_seal(
        self,
        seal: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal | None,
        contract_id: str,
    ) -> str | None:
        """Evaluate contract/framework seal mapping conclusive absence/unconfirmed/mismatch to CONTRACT_SEAL_MISSING (L3-45)."""
        _, serr, _ = self.evaluate_seal(
            seal, chain, required_depth=1, journal=journal, subject_id=contract_id, subject_kind="contract"
        )
        if serr != "SEAL_UNAVAILABLE":
            return serr
        assert chain.raw.get("node_reachable") is not False
        exp_spk, _ = sl.compile_script_policy(seal["script_policy"])
        tx = chain.get_tx(seal["txid"])
        conf_h = self._tx_confirmed_height(tx, chain)
        out = chain.get_output(seal["txid"], seal["vout"]) if tx else None
        if not tx or conf_h is None or not out or out.get("script_pubkey_hex") != exp_spk.hex():
            return "CONTRACT_SEAL_MISSING"
        return "SEAL_UNAVAILABLE"

    def _verify_contract_and_framework(
        self,
        *,
        contract_id: str,
        leaf_gp: dict[str, Any],
        iss_pin: dict[str, Any],
        rcpt_spec: dict[str, Any],
        wstate: dict[str, Any] | None,
        ppath: list[dict[str, Any]] | None,
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal | None,
        executor_cfg: dict[str, Any] | None,
        inv_action: str | None = None,
        inv_arguments: dict[str, Any] | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, Any] | None = None,
        require_runtime_config: bool = True,
        decision_now: int | None = None,
    ) -> tuple[bool, VerifierResult | None, dict[str, Any]]:
        """Shared SPEC-06 §4 Step 8 contract & framework verification (admit_and_reserve + federation, D17-H20, L3-20/26/28/45)."""
        now_t = decision_now if decision_now is not None else self._decision_now(chain)
        active_not_after_unix: list[int] = []
        if journal is not None:
            c_cl = journal.lookup_closure(
                {"subject_id": contract_id, "subject_kind": "contract"},
                legacy_key=contract_id,
            )
            if c_cl is not None:
                return False, VerifierResult("REFUSE", c_cl["cause"]), {}
        c_obj = bundle.get("contract")
        if c_obj is None:
            return False, VerifierResult("REFUSE", "CONTRACT_NOT_PRESENTED"), {}
        ok_co, co_res = self._verify_object_wire(c_obj, expected_type="seallink-contract/1")
        if not ok_co:
            return False, VerifierResult("REFUSE", co_res), {}
        c_obj = co_res
        if c_obj["network"] != self.pinned_network or c_obj["genesis"] != self.pinned_genesis:
            return False, VerifierResult("REFUSE", "CHAIN_MISMATCH"), {}
        if sl.object_id(c_obj) != contract_id:
            return False, VerifierResult("REFUSE", "CONTRACT_ID_MISMATCH"), {}
        if "framework_id" in c_obj:
            if journal is not None:
                fw_cl = journal.lookup_closure(
                    {"subject_id": c_obj["framework_id"], "subject_kind": "contract"},
                    legacy_key=c_obj["framework_id"],
                )
                if fw_cl is not None:
                    return False, VerifierResult("REFUSE", fw_cl["cause"]), {}
            fw_obj = bundle.get("framework_contract")
            if fw_obj is None:
                return False, VerifierResult("REFUSE", "CONTRACT_NOT_PRESENTED"), {}
            ok_fw, fw_res = self._verify_object_wire(fw_obj, expected_type="seallink-contract/1")
            if not ok_fw:
                return False, VerifierResult("REFUSE", fw_res), {}
            fw_obj = fw_res
            if fw_obj["network"] != self.pinned_network or fw_obj["genesis"] != self.pinned_genesis:
                return False, VerifierResult("REFUSE", "CHAIN_MISMATCH"), {}
            if sl.object_id(fw_obj) != c_obj["framework_id"]:
                return False, VerifierResult("REFUSE", "CONTRACT_ID_MISMATCH"), {}
            if "framework_id" in fw_obj:
                return False, VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH"), {}
            if "seal" not in fw_obj:
                return False, VerifierResult("REFUSE", "CONTRACT_SEAL_MISSING"), {}
            fw_serr = self._evaluate_contract_seal(fw_obj["seal"], chain, journal, c_obj["framework_id"])
            if fw_serr:
                return False, VerifierResult("REFUSE", fw_serr), {}
            fww = fw_obj["window"]
            cw_chk = c_obj["window"]
            if cw_chk["not_before_height"] < fww["not_before_height"] or (
                "not_after_height" in fww
                and ("not_after_height" not in cw_chk or cw_chk["not_after_height"] > fww["not_after_height"])
            ):
                return False, VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH"), {}
            if "not_after_unix" in fww:
                active_not_after_unix.append(int(fww["not_after_unix"]))
                if now_t >= fww["not_after_unix"]:
                    return False, VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED"), {}

        # Resolve confirmed 0x07 anchor timestamp (or confirmed 0x01 grant anchor fallback);
        # L3-28: NEVER silently fall back to wall-clock when a confirmed 0x07 OR 0x01 anchor lacks block_time!
        c_anchor_time: int | None = None
        c_anchor_height: int | None = None
        c_atxid = bundle.get("contract_anchor_txid")
        if c_atxid:
            c_atx = chain.get_tx(c_atxid)
            c_atx_h = self._tx_confirmed_height(c_atx, chain)
            if (
                self._decode_opreturn_tx(c_atx, chain=chain, expected_action="0x07", expected_commitment=contract_id) is None
                or c_atx is None
                or c_atx_h is None
                or "block_time" not in c_atx
                or c_atx["block_time"] is None
            ):
                return False, VerifierResult("REFUSE", "CHAIN_FRAME_INVALID"), {}
            if not self._tx_satisfies_witness_w(c_atx, chain):
                return False, VerifierResult("REFUSE", "CHAIN_TX_CONSTRUCTION"), {}
            c_anchor_height = c_atx_h
            c_anchor_time = int(c_atx["block_time"])
        elif ppath:
            g_itxid = ppath[-1].get("issuance_txid") or ppath[0].get("issuance_txid")
            g_itx = chain.get_tx(g_itxid) if g_itxid else None
            g_itx_h = self._tx_confirmed_height(g_itx, chain)
            if g_itx is not None and g_itx_h is not None:
                if g_itx.get("block_time") is None:
                    return False, VerifierResult("REFUSE", "CHAIN_FRAME_INVALID"), {}
                c_anchor_height = g_itx_h
                c_anchor_time = int(g_itx["block_time"])
        ca_res = self.verify_contract_assents(
            c_obj,
            bundle.get("contract_assents", []),
            origin_bundle,
            chain,
            origin_bundles_by_oid=origin_bundles_by_oid,
            anchor_time=c_anchor_time,
            anchor_height=c_anchor_height,
            contract_anchor_txid=c_atxid,
            assent_anchors=bundle.get("assent_anchors"),
            journal=journal,
        )
        if ca_res.verdict != "ADMIT":
            return False, VerifierResult("REFUSE", ca_res.refusal_code), {}
        if "seal" not in c_obj:
            return False, VerifierResult("REFUSE", "CONTRACT_SEAL_MISSING"), {}
        c_serr = self._evaluate_contract_seal(c_obj["seal"], chain, journal, contract_id)
        if c_serr:
            return False, VerifierResult("REFUSE", c_serr), {}
        cw = c_obj["window"]
        if leaf_gp["not_before_height"] < cw["not_before_height"] or (
            "not_after_height" in cw and leaf_gp["not_after_height"] > cw["not_after_height"]
        ):
            return False, VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH"), {}
        if "not_after_unix" in cw:
            active_not_after_unix.append(int(cw["not_after_unix"]))
            if now_t >= cw["not_after_unix"]:
                return False, VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED"), {}
        # Bind root grant issuer AND leaf grant recipient to distinct contract party identities!
        parties = c_obj.get("parties", [])
        iss_oid_match = wstate["origin_id"] if wstate is not None else None
        issuer_pts = [pt for pt in parties if self._party_matches_actor(pt, iss_pin, is_recipient=False, actor_origin_id=iss_oid_match)]
        rcpt_pts = [pt for pt in parties if self._party_matches_actor(pt, rcpt_spec, is_recipient=True)]
        if not issuer_pts or not rcpt_pts or not any(
            ipt["party_id"] != rpt["party_id"] and self._party_identity_key(ipt) != self._party_identity_key(rpt)
            for ipt in issuer_pts
            for rpt in rcpt_pts
        ):
            return False, VerifierResult("REFUSE", "CONTRACT_TERMS_MISMATCH"), {}
        # Closed MachineClauseTerms validation, mechanical narrowing, & fail-closed config_sha256 (L3-20)!
        cl_res_err, req_cfg = self._verify_contract_disclosed_clauses(
            c_obj,
            bundle.get("disclosed_clauses", {}),
            leaf_gp=leaf_gp,
            executor_cfg=executor_cfg,
            inv_action=inv_action,
            inv_arguments=inv_arguments,
            require_runtime_config=require_runtime_config,
        )
        if cl_res_err is not None:
            return False, VerifierResult("REFUSE", cl_res_err), {}
        return True, None, {
            "active_not_after_unix": active_not_after_unix,
            "contract_config_sha256": req_cfg,
            "contract_obj": c_obj,
        }

    def _verify_contract_disclosed_clauses(
        self,
        c_obj: dict[str, Any],
        disclosed: Any,
        *,
        leaf_gp: dict[str, Any] | None = None,
        executor_cfg: dict[str, Any] | None = None,
        inv_action: str | None = None,
        inv_arguments: dict[str, Any] | None = None,
        require_runtime_config: bool = True,
    ) -> tuple[str | None, str | None]:
        """Unified MachineClauseTerms disclosure, mechanical narrowing, & fail-closed config_sha256 check (L3-19/20/42)."""
        declared_machine_caps: list[dict[str, Any]] = []
        clause_cfg_hashes: set[str] = set()
        terms_ok = True
        for idx in c_obj.get("machine_clause_indices", []):
            d = (disclosed.get(str(idx)) or disclosed.get(idx)) if isinstance(disclosed, dict) else None
            if not isinstance(d, dict) or "salt_hex" not in d or "clause" not in d:
                terms_ok = False
                break
            try:
                ok_cm = sl.clause_commit(d["salt_hex"], d["clause"]) == c_obj["clause_commitments"][idx]
            except (ValueError, TypeError, IndexError):
                ok_cm = False
            cl_err = (
                validate_against_schema("schemas/contract.schema.json#/$defs/ClauseObject", d["clause"], require_jsonschema=self.require_jsonschema)
                if (ok_cm and self.enforce_schemas)
                else None
            )
            mterms = d["clause"].get("machine_terms") if (ok_cm and cl_err is None) else None
            if not isinstance(mterms, dict) or (
                leaf_gp is not None
                and (
                    ("not_before_height" in mterms and leaf_gp["not_before_height"] < mterms["not_before_height"])
                    or ("not_after_height" in mterms and leaf_gp["not_after_height"] > mterms["not_after_height"])
                )
            ):
                terms_ok = False
                break
            if "capabilities" in mterms:
                declared_machine_caps.extend(mterms["capabilities"])
            if "config_sha256" in mterms:
                clause_cfg_hashes.add(mterms["config_sha256"])
        if not terms_ok or (
            leaf_gp is not None
            and declared_machine_caps
            and any(not any(self._capability_narrows(gcap, mcap) for mcap in declared_machine_caps) for gcap in leaf_gp["capabilities"])
        ):
            return "CONTRACT_TERMS_MISMATCH", None
        req_cfg = c_obj.get("config_sha256")
        if clause_cfg_hashes:
            if len(clause_cfg_hashes) != 1 or req_cfg is None or req_cfg != next(iter(clause_cfg_hashes)):
                return "CONTRACT_TERMS_MISMATCH", None
        rt_cfg = executor_cfg.get("runtime_config_sha256") if isinstance(executor_cfg, dict) else None
        arg_cfg = inv_arguments.get("config_sha256") if isinstance(inv_arguments, dict) else None
        cfg_ok = True
        if req_cfg is not None:
            if (require_runtime_config and rt_cfg is None) or (rt_cfg is not None and rt_cfg != req_cfg) or (arg_cfg is not None and arg_cfg != req_cfg):
                cfg_ok = False
        elif inv_action == "agent/session" and isinstance(inv_arguments, dict) and inv_arguments.get("op") == "start":
            cfg_ok = False
        if not cfg_ok:
            return "CONTRACT_CONFIG_MISMATCH", None
        return None, req_cfg

    def _verify_backing_grant_chain(
        self,
        *,
        ppath: list[dict[str, Any]],
        grants_by_id: dict[str, dict[str, Any]],
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        local_action_profiles: dict[str, dict[str, Any]],
        act_meta: dict[str, Any] | None,
        inv_action: str | None,
        inv_arguments: dict[str, Any] | None,
        inv_caddr: str | None,
        use_txid: str | None,
        for_session_open: bool = False,
    ) -> tuple[bool, VerifierResult | None, dict[str, Any]]:
        """Shared SPEC-06 §4 Steps 6–10d backing-grant chain verification (used by BOTH admit_and_reserve & verify_session_open, G7-03)."""
        root_gid = ppath[0]["grant_id"]
        leaf_gid = ppath[-1]["grant_id"]
        root_grant = grants_by_id[root_gid]
        leaf_grant = grants_by_id[leaf_gid]
        root_gp = root_grant["payload"]
        leaf_gp = leaf_grant["payload"]
        rcpt_spec = leaf_gp["recipient"]

        # Step 6: Durable closure check across grant, row, role, seal, & contract (H-4, G7-06, D17-H02)
        for pe in ppath:
            gid = pe["grant_id"]
            cl = journal.lookup_closure({"subject_id": gid, "subject_kind": "grant"}, legacy_key=gid)
            if cl is not None:
                if cl.get("cause") == "SINGLE_USE_CONSUMED":
                    return False, VerifierResult("REFUSE", "INVOKE_REPLAY"), {}
                return False, VerifierResult("REFUSE", "GRANT_CLOSED"), {}
        if len(ppath) == 2 and "parent" in leaf_gp:
            ord_i = leaf_gp["parent"]["ordinal"]
            rcl = journal.lookup_closure(
                {"grant_id": root_gid, "ordinal": ord_i, "subject_kind": "row"},
                legacy_key=f"{root_gid}:{ord_i}",
            )
            if rcl is not None and rcl.get("cause") == "GRANT_ROW_STOPPED":
                return False, VerifierResult("REFUSE", "GRANT_ROW_STOPPED"), {}
        iss_pin = root_gp["issuer"]
        iss_name = iss_pin["name"]
        root_recent_h = chain.raw.get("blocks", {}).get(root_gp["recent_block"])
        presented_rpol = iss_pin.get("role_policy") or (
            root_grant.get("signatures", {}).get("policy")
            if isinstance(root_grant.get("signatures"), dict)
            else None
        )
        if isinstance(presented_rpol, dict):
            role_subj_6c = {
                "name": iss_name,
                "policy_sha256": _policy_sha256(presented_rpol),
                "registration": iss_pin["registration"],
                "role": "grant",
                "subject_kind": "role",
            }
            role_cl_comp = journal.lookup_closure(role_subj_6c, cause="CRED_ISSUER_CLOSED")
            if role_cl_comp is not None:
                ex_hc = role_cl_comp.get("subject", {}).get("cutoff_height")
                if ex_hc is None or chain.tip_height >= int(ex_hc):
                    return False, VerifierResult("REFUSE", "CRED_ISSUER_CLOSED"), {}
            role_cl_rot = journal.lookup_closure(role_subj_6c, cause="NAME_ROLE_CHANGED")
            if role_cl_rot is not None:
                ex_rbh = role_cl_rot.get("subject", {}).get("retired_before_height")
                if ex_rbh is None or (root_recent_h is not None and root_recent_h < int(ex_rbh)):
                    return False, VerifierResult("REFUSE", "NAME_ROLE_CHANGED"), {}
        if "contract_id" in leaf_gp:
            c_cl = journal.lookup_closure(
                {"subject_id": leaf_gp["contract_id"], "subject_kind": "contract"},
                legacy_key=leaf_gp["contract_id"],
            )
            if c_cl is not None:
                return False, VerifierResult("REFUSE", c_cl["cause"]), {}
        for g in (root_grant, leaf_grant):
            rev = g["payload"]["revocation"]
            # D17-H02 / L3-07: Raw seal-subject closures apply ONLY to revocable seals (NEVER to single_use_1_of_2!)
            if rev["mode"] == "seal" and rev.get("kind") != "single_use":
                s_op = {"txid": rev["seal"]["txid"], "vout": rev["seal"]["vout"]}
                scl = journal.lookup_closure(
                    {"outpoint": s_op, "subject_kind": "seal"},
                    legacy_key=_outpoint_key(s_op),
                )
                if scl is not None:
                    return False, VerifierResult("REFUSE", "SEAL_SPENT"), {}

        # Step 7: Issuer identity, permanent origin/ward detection (history + presented bundle ONLY — no registered_bindings, D17-B02), & guardianship
        nrec, nerr = self.resolve_name(
            iss_pin["name"],
            chain,
            expected_owner_policy=iss_pin["owner_policy"],
            expected_registration=iss_pin["registration"],
            allow_unresolved_voluntary_rebind=True,
        )
        if nerr:
            return False, VerifierResult("REFUSE", nerr), {}
        assert nrec is not None

        root_recent_h = chain.raw.get("blocks", {}).get(root_gp["recent_block"])
        origin_bundle = bundle.get("origin_bundle")
        origin_bundles_by_oid = bundle.get("origin_bundles_by_oid")
        ward_details: dict[str, Any] = {}
        hist_oid = nrec.get("_historical_origin_id")
        if not hist_oid and isinstance(origin_bundle, dict):
            ob_nb = origin_bundle.get("name_binding")
            ob_op = origin_bundle.get("origin", {}).get("payload") if isinstance(origin_bundle.get("origin"), dict) else None
            if (
                isinstance(ob_nb, dict)
                and ob_nb.get("registration") == iss_pin["registration"]
                and isinstance(ob_op, dict)
                and ob_op.get("type") == "seallink-origin/1"
            ):
                try:
                    hist_oid = sl.object_id(ob_op)
                except Exception:
                    pass
        is_origin_cert = bool(hist_oid)
        if not is_origin_cert and nrec.get("_voluntary_rebinds"):
            return False, VerifierResult("REFUSE", "ORIGIN_STATUS_INCOMPLETE"), {}
        wstate: dict[str, Any] | None = None
        if is_origin_cert:
            assert hist_oid is not None
            ob_iss = self._pick_origin_bundle_for_oid(hist_oid, origin_bundle, origin_bundles_by_oid)
            wstate, oerr = self.verify_origin_and_status(ob_iss, chain, journal=journal)
            if oerr:
                return False, VerifierResult("REFUSE", oerr), {}
            assert wstate is not None
            if not _name_pin_equal(wstate.get("effective_binding", wstate["binding"]), iss_pin):
                return False, VerifierResult("REFUSE", "ORIGIN_BINDING_INVALID"), {}
            if wstate["capacity"] == "ward":
                ok_wa, werr, ward_details = self.verify_ward_approvals(
                    root_grant, wstate, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
                )
                if not ok_wa:
                    return False, VerifierResult("REFUSE", werr), {}
        if wstate is None or wstate["capacity"] != "ward":
            # M-8: Check confirmed on-chain 0x0b compromise on presented_rpol BEFORE role-rotation check
            if isinstance(presented_rpol, dict):
                min_hc_pre = self._policy_compromised_cutoff(nrec, iss_pin, "grant", presented_rpol, chain)
                if min_hc_pre is not None:
                    _, jcerr = _record_closure_checked(
                        journal,
                        {
                            "cutoff_height": min_hc_pre,
                            "name": iss_name,
                            "policy_sha256": _policy_sha256(presented_rpol),
                            "registration": iss_pin["registration"],
                            "role": "grant",
                            "subject_kind": "role",
                        },
                        "CRED_ISSUER_CLOSED",
                        observed_at=chain.now,
                        observed_height=chain.tip_height,
                    )
                    if jcerr is not None:
                        return False, VerifierResult("REFUSE", jcerr), {}
                    return False, VerifierResult("REFUSE", "CRED_ISSUER_CLOSED"), {}
            rpol, rerr = self.resolve_role_policy(nrec, "grant", iss_pin.get("role_policy"), recent_block_height=root_recent_h)
            if rerr:
                if rerr == "NAME_ROLE_CHANGED":
                    hist_pol = self._resolve_historical_role_policy(nrec, "grant", iss_pin.get("role_policy"), at_height=root_recent_h)
                    if hist_pol is not None and sl.verify_signature_set(
                        sl.signing_digest(root_gp),
                        root_grant.get("signatures", {}),
                        expected_policy=hist_pol,
                        obj_type="seallink-grant/1",
                    )[0]:
                        rbh = self._first_role_change_height(nrec, "grant", root_recent_h, chain)
                        rot_subj: dict[str, Any] = {
                            "name": iss_name,
                            "policy_sha256": _policy_sha256(hist_pol),
                            "registration": iss_pin["registration"],
                            "role": "grant",
                            "subject_kind": "role",
                        }
                        if rbh is not None:
                            rot_subj["retired_before_height"] = rbh
                        _, jcerr2 = _record_closure_checked(
                            journal,
                            rot_subj,
                            "NAME_ROLE_CHANGED",
                            observed_at=chain.now,
                            observed_height=chain.tip_height,
                        )
                        if jcerr2 is not None:
                            return False, VerifierResult("REFUSE", jcerr2), {}
                        return False, VerifierResult("REFUSE", "NAME_ROLE_CHANGED"), {}
                    if hist_pol is None and nrec.get("_value_obj", {}).get("link", {}).get("grant") is None:
                        return False, VerifierResult("REFUSE", "NAME_ROLE_CHANGED"), {}
                    return False, VerifierResult("REFUSE", "WIRE_SIGNATURE"), {}
                return False, VerifierResult("REFUSE", rerr), {}
            assert rpol is not None
            ok_rs, rscode = sl.verify_signature_set(
                sl.signing_digest(root_gp), root_grant.get("signatures", {}), expected_policy=rpol, obj_type="seallink-grant/1"
            )
            if not ok_rs:
                return False, VerifierResult("REFUSE", rscode), {}

        # Step 8: Contract and framework checks (via shared helper, D17-H20, L3-20/26/28/45)
        resolved_contract_cfg: str | None = None
        active_not_after_unix: list[int] = []
        if act_meta is not None and act_meta.get("requires_contract", False) and "contract_id" not in leaf_gp:
            return False, VerifierResult("REFUSE", "GRANT_CONTRACT_REQUIRED"), {}
        if "contract_id" in leaf_gp:
            ok_cf, err_cf, cf_det = self._verify_contract_and_framework(
                contract_id=leaf_gp["contract_id"],
                leaf_gp=leaf_gp,
                iss_pin=iss_pin,
                rcpt_spec=rcpt_spec,
                wstate=wstate,
                ppath=ppath,
                bundle=bundle,
                chain=chain,
                journal=journal,
                executor_cfg=executor_cfg,
                inv_action=inv_action,
                inv_arguments=inv_arguments,
                origin_bundle=origin_bundle,
                origin_bundles_by_oid=origin_bundles_by_oid,
                require_runtime_config=True,
                decision_now=self._decision_now(chain),
            )
            if not ok_cf:
                return False, err_cf, {}
            active_not_after_unix.extend(cf_det.get("active_not_after_unix", []))
            resolved_contract_cfg = cf_det.get("contract_config_sha256")

        # Step 9: Depth-2 Re-delegation checks (R8.5, R8.6, row-coin spend, stop coin with operator_min_depth L3-36, notary B-4, recipient_rule B-6, narrowing)
        matched_parent_template: dict[str, Any] | None = None
        if len(ppath) == 2:
            if "delegate" not in root_gp or "parent" not in leaf_gp or "delegate" in leaf_gp:
                return False, VerifierResult("REFUSE", "GRANT_NOT_DELEGABLE"), {}
            if leaf_gp["parent"]["grant_id"] != root_gid:
                return False, VerifierResult("REFUSE", "GRANT_NOT_DELEGABLE"), {}
            del_spec = root_gp["delegate"]
            ok_r85, _ = sl.check_whole_parent_budget_r85(del_spec, parent_capabilities=root_gp["capabilities"])
            if not ok_r85:
                return False, VerifierResult("REFUSE", "GRANT_CHILD_WIDER"), {}
            if not sl.check_disjoint_ranges_r86(root_gp):
                return False, VerifierResult("REFUSE", "GRANT_ROW_INVALID"), {}
            ordinal = leaf_gp["parent"]["ordinal"]
            cur_ord = 0
            matched_group = None
            row_outpoint = None
            row_script_policy = None
            stop_outpoint = None
            for gspec in del_spec["groups"]:
                for rng in gspec["ranges"]:
                    if cur_ord + 1 <= ordinal <= cur_ord + rng["count"]:
                        offset = ordinal - cur_ord - 1
                        matched_group = gspec
                        row_outpoint = {"txid": rng["txid"], "vout": rng["first"] + offset}
                        row_script_policy = rng["script_policy"]
                        if "stop_txid" in rng:
                            stop_outpoint = {
                                "txid": rng["stop_txid"],
                                "vout": rng["stop_first"] + offset,
                                "script_policy": rng["stop_script_policy"],
                            }
                        break
                    cur_ord += rng["count"]
                if matched_group is not None:
                    break
            if matched_group is None or row_outpoint is None:
                return False, VerifierResult("REFUSE", "GRANT_ROW_INVALID"), {}
            # H-8 / F-11b / D17-B14: Fail-closed verification that row coin creation tx & output exist, active-chain confirmed <= parent.recent_block, and match script_policy!
            row_cre_tx = chain.get_tx(row_outpoint["txid"])
            row_cre_h = self._tx_confirmed_height(row_cre_tx, chain)
            r_out_obj = chain.get_output(row_outpoint["txid"], row_outpoint["vout"])
            exp_rspk = sl.compile_script_policy(row_script_policy)[0] if row_script_policy is not None else None
            row_valid = (
                row_cre_tx is not None
                and row_cre_h is not None
                and (root_recent_h is None or row_cre_h <= root_recent_h)
                and r_out_obj is not None
                and (exp_rspk is None or r_out_obj.get("script_pubkey_hex") == exp_rspk.hex())
                and self._tx_satisfies_witness_w(row_cre_tx, chain)
            )
            c_itxid = ppath[1].get("issuance_txid")
            c_itx = chain.get_tx(c_itxid) if c_itxid else None
            spent_set = {f"{i['prev_txid']}:{i['prev_vout']}" for i in (c_itx.get("inputs", []) if c_itx else [])}
            if not row_valid or not c_itx or _outpoint_key(row_outpoint) not in spent_set:
                return False, VerifierResult("REFUSE", "GRANT_ROW_INVALID"), {}
            # M-3 / L3-36: Enforce max(root_gp.min_depth, operator_min_depth) via evaluate_seal + fenced closure!
            if stop_outpoint is not None:
                req_stop_depth = max(root_gp.get("min_depth", 1), self.operator_min_depth)
                _, serr_stop, _ = self.evaluate_seal(
                    stop_outpoint, chain, required_depth=req_stop_depth, journal=None
                )
                if serr_stop == "SEAL_SPENT":
                    sout_sp = chain.get_output(stop_outpoint["txid"], stop_outpoint["vout"]) or {}
                    _, jcerr_s = _record_closure_checked(
                        journal,
                        {"grant_id": root_gid, "ordinal": ordinal, "subject_kind": "row"},
                        "GRANT_ROW_STOPPED",
                        observed_at=chain.now,
                        observed_height=chain.tip_height,
                        spend_txid=sout_sp.get("spent_by_txid", "0" * 64),
                    )
                    if jcerr_s is not None:
                        return False, VerifierResult("REFUSE", jcerr_s), {}
                    return False, VerifierResult("REFUSE", "GRANT_ROW_STOPPED"), {}
                if serr_stop:
                    return False, VerifierResult("REFUSE", serr_stop), {}
            tpl = matched_group["template"]
            matched_parent_template = tpl
            if tpl["notary_mode"] == "required_act":
                n_res = self.verify_notary_act(
                    bundle.get("notary_act"),
                    bundle.get("notary_anchor_txid"),
                    chain,
                    journal=journal,
                    allowed_notaries=del_spec.get("notaries"),
                    expected_notary_name=tpl.get("notary_name"),
                    expected_child_binding={"parent_grant_id": root_gid, "child_grant_id": leaf_gid, "ordinal": ordinal},
                    log_ctx=bundle.get("notary_log_ctx"),
                    heartbeat_max_blocks=bundle.get("notary_heartbeat_max_blocks"),
                    expected_log_id=bundle.get("notary_expected_log_id"),
                    origin_bundle=bundle.get("notary_origin_bundle"),
                    _step_budget=[self.max_total_0x14_steps],
                )
                if n_res.verdict != "ADMIT":
                    return False, VerifierResult("REFUSE", n_res.refusal_code if n_res.refusal_code in ("LOG_COMPROMISED", "LOG_ENTRY_REVOKED", "CRED_ISSUER_CLOSED", "CRED_REVOKED_FOR_CAUSE", "SEAL_SPENT", "SEAL_UNAVAILABLE") else "NOTARY_REQUIRED"), {}
            ok_cs, cscode = sl.verify_signature_set(
                sl.signing_digest(leaf_gp),
                leaf_grant.get("signatures", {}),
                expected_policy={"m": 1, "pks": [del_spec["key"]]},
                obj_type="seallink-grant/1",
            )
            if not ok_cs:
                return False, VerifierResult("REFUSE", cscode), {}
            if (
                leaf_gp["genesis"] != root_gp["genesis"]
                or leaf_gp.get("contract_id") != root_gp.get("contract_id")
                or leaf_gp.get("executor") != tpl["executor"]
                or leaf_gp.get("min_depth", 1) < root_gp.get("min_depth", 1)
                or leaf_gp["not_before_height"] < root_gp["not_before_height"]
                or leaf_gp["not_after_height"] > root_gp["not_after_height"]
                or (
                    "not_after_unix" in root_gp
                    and ("not_after_unix" not in leaf_gp or leaf_gp["not_after_unix"] > root_gp["not_after_unix"])
                )
            ):
                return False, VerifierResult("REFUSE", "GRANT_CHILD_WIDER"), {}
            rrule = tpl["recipient_rule"]
            rmode_rule = rrule["mode"]
            rcpt_ok = False
            if rmode_rule == "exact_key":
                rcpt_ok = (
                    rcpt_spec.get("mode") == "key"
                    and rcpt_spec.get("alg") == rrule.get("alg")
                    and rcpt_spec.get("key") == rrule["key"]
                    and rcpt_spec.get("rp_id") == rrule.get("rp_id")
                    and _PRESENCE_RANK.get(rcpt_spec.get("presence"), 0) >= _PRESENCE_RANK.get(rrule.get("presence"), 0)
                )
            elif rmode_rule == "exact_name":
                rcpt_ok = (
                    rcpt_spec.get("mode") == "name"
                    and _name_pin_equal(rcpt_spec, rrule)
                    and _PRESENCE_RANK.get(rcpt_spec.get("min_presence"), 0) >= _PRESENCE_RANK.get(rrule.get("min_presence"), 0)
                )
            elif (
                rmode_rule == "member_class"
                and rcpt_spec.get("mode") == "name"
                and _PRESENCE_RANK.get(rcpt_spec.get("min_presence"), 0) >= _PRESENCE_RANK.get(rrule.get("min_presence"), 0)
            ):
                manifests_b = bundle.get("manifests", {})
                mproofs_b = bundle.get("member_proofs", {})
                for op_pin in rrule.get("operators", []):
                    op_nrec, op_err = self.resolve_name(
                        op_pin["name"],
                        chain,
                        expected_owner_policy=op_pin["owner_policy"],
                        expected_registration=op_pin["registration"],
                        allow_unresolved_voluntary_rebind=(origin_bundle is not None or bool(origin_bundles_by_oid)),
                    )
                    if op_err or op_nrec is None:
                        continue
                    # D17-B04: Unconditional origin/ward/end gate on member_class operator!
                    if self._verify_rebound_pin(
                        op_nrec,
                        op_pin,
                        origin_bundle,
                        chain,
                        journal,
                        origin_bundles_by_oid=origin_bundles_by_oid,
                        enforce_origin_if_bound=True,
                        forbid_ward=True,
                    ) is not None:
                        continue
                    op_man, op_merr = self.resolve_manifest(op_pin["name"], op_nrec, manifests_b, chain, journal)
                    if op_merr or op_man is None:
                        continue
                    mset_pin = op_man.get("sets", {}).get("members")
                    if not mset_pin:
                        continue
                    mproof = mproofs_b.get(mset_pin["sha256"]) or mproofs_b.get(op_pin["name"])
                    if mproof is None:
                        continue
                    m_res = self.verify_member_entry_proof(
                        mproof,
                        rcpt_spec,
                        op_pin["name"],
                        op_man,
                        chain,
                        journal=journal,
                        required_depth=self.operator_min_depth,
                        expected_registration=op_pin["registration"],
                        expected_owner_policy=op_pin["owner_policy"],
                        origin_bundle=origin_bundle,
                        origin_bundles_by_oid=origin_bundles_by_oid,
                    )
                    if m_res.verdict == "ADMIT":
                        rcpt_ok = True
                        break
            c_spol = leaf_gp["revocation"]["seal"]["script_policy"]
            seal_key_ok = (
                (c_spol["kind"] == "key" and c_spol["pk"] == del_spec["child_seal_key"])
                or (c_spol["kind"] == "branch" and c_spol["template"] == "single_use_1_of_2" and c_spol["keys"]["issuer"] == del_spec["child_seal_key"])
            )
            caps_ok = all(any(self._capability_narrows(ccap, pcap) for pcap in tpl["capabilities"]) for ccap in leaf_gp["capabilities"])
            if not (rcpt_ok and seal_key_ok and caps_ok):
                return False, VerifierResult("REFUSE", "GRANT_CHILD_WIDER"), {}

        # Step 10: Grant window, active-chain recent_block (ALL modes, L3-21), SL-GRNT-004 issuer expiry bound, revocation/single-use seal, linkage
        journal_writes: list[dict[str, Any]] = []
        resolved_use_txid: str | None = use_txid
        dec_now = self._decision_now(chain)
        for idx_pe, pe in enumerate(ppath):
            g = grants_by_id[pe["grant_id"]]
            gp = g["payload"]
            gid = pe["grant_id"]
            if "not_after_unix" in gp:
                active_not_after_unix.append(int(gp["not_after_unix"]))
            if not (gp["not_before_height"] <= chain.tip_height < gp["not_after_height"]) or (
                "not_after_unix" in gp and dec_now >= gp["not_after_unix"]
            ):
                return False, VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED"), {}
            # L3-21: Validate recent_block on active chain AND not_before_height >= r_height for ALL grants (including window_only!)
            r_height = chain.raw.get("blocks", {}).get(gp["recent_block"])
            if r_height is None:
                return False, VerifierResult("REFUSE", "CHAIN_RECENCY_INVALID"), {}
            if gp["not_before_height"] < r_height:
                return False, VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED"), {}
            rev = gp["revocation"]
            if for_session_open and (rev["mode"] != "seal" or rev["kind"] != "revocable"):
                return False, VerifierResult("REFUSE", "SESSION_INVALID"), {}
            if rev["mode"] == "window_only":
                if not self.allow_window_only or (act_meta is not None and act_meta.get("require_seal", True)):
                    return False, VerifierResult("REFUSE", "GRANT_SEAL_REQUIRED"), {}
            else:
                anc_err = self._verify_issuance_anchor_live(
                    g, pe, chain, recent_height=int(r_height), allow_batch=(idx_pe == 0 and "parent" not in gp), nrec=(nrec if idx_pe == 0 else None)
                )
                if anc_err is not None:
                    return False, VerifierResult("REFUSE", anc_err), {}
                seal_obj = rev["seal"]
                req_depth = max(gp.get("min_depth", 1), self.operator_min_depth)
                if rev["kind"] == "revocable":
                    _, serr, jw = self.evaluate_seal(
                        seal_obj, chain, required_depth=req_depth, journal=journal, subject_id=gid, subject_kind="grant"
                    )
                    if jw:
                        journal_writes.append(jw)
                    if serr:
                        return False, VerifierResult("REFUSE", serr, journal_writes=journal_writes), {}
                else:
                    assert inv_caddr is not None
                    _, serr, jw = self.evaluate_single_use_seal(
                        seal_obj, use_txid, inv_caddr, req_depth, chain, journal=journal, grant_id=gid
                    )
                    if jw:
                        journal_writes.append(jw)
                    if serr:
                        return False, VerifierResult("REFUSE", serr, journal_writes=journal_writes), {}
                    if resolved_use_txid is None:
                        s_out_su = chain.get_output(seal_obj["txid"], seal_obj["vout"])
                        if s_out_su and isinstance(s_out_su.get("spent_by_txid"), str):
                            resolved_use_txid = s_out_su["spent_by_txid"]

        # 10d. Executor binding: evaluate executor_ref strictly against leaf_gp["capabilities"] (G7-17: provider_of == iss_pin!)
        if "executor_ref" in leaf_gp:
            for cap in leaf_gp["capabilities"]:
                cmeta = ACTION_PROFILES.get(cap["action"]) or local_action_profiles.get(cap["action"]) or {"allows_executor_ref": False, "external_mutation": True}
                if cmeta.get("external_mutation", True) or not cmeta.get("allows_executor_ref", False):
                    return False, VerifierResult("REFUSE", "GRANT_EXECUTOR_REF_FORBIDDEN"), {}
            eref = leaf_gp["executor_ref"]
            if eref["provider_of"] != iss_pin["name"]:
                return False, VerifierResult("REFUSE", "GRANT_TARGET_UNAUTHORIZED"), {}
            holder_rec, herr = self.resolve_name(
                eref["provider_of"],
                chain,
                expected_owner_policy=iss_pin["owner_policy"],
                expected_registration=iss_pin["registration"],
                allow_unresolved_voluntary_rebind=True,
            )
            if herr:
                return False, VerifierResult("REFUSE", herr), {}
            assert holder_rec is not None
            holder_man, merr = self.resolve_manifest(eref["provider_of"], holder_rec, bundle.get("manifests", {}), chain, journal)
            if merr:
                return False, VerifierResult("REFUSE", merr), {}
            assert holder_man is not None
            matched_prov = None
            for pe_prov in holder_man.get("providers", []):
                if pe_prov["service_type"] == eref["service_type"] and pe_prov["label"] == eref["label"]:
                    matched_prov = pe_prov["provider"]
                    break
            if matched_prov is None:
                return False, VerifierResult("REFUSE", "SERVICE_PROVIDER_UNBOUND"), {}
            prov_ob = bundle.get("provider_origin_bundle") or origin_bundle
            prov_rec, perr = self.resolve_name(
                matched_prov["name"],
                chain,
                expected_owner_policy=matched_prov["owner_policy"],
                expected_registration=matched_prov["registration"],
                allow_unresolved_voluntary_rebind=(prov_ob is not None or bool(origin_bundles_by_oid)),
            )
            if perr:
                return False, VerifierResult("REFUSE", perr), {}
            assert prov_rec is not None
            # D17-B04 / L3-02: Unconditional universal origin / ward / end gate on executor_ref provider!
            rb_err_p = self._verify_rebound_pin(
                prov_rec,
                matched_prov,
                prov_ob,
                chain,
                journal,
                origin_bundles_by_oid=origin_bundles_by_oid,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err_p:
                return False, VerifierResult("REFUSE", rb_err_p), {}
            prov_man, pmerr = self.resolve_manifest(matched_prov["name"], prov_rec, bundle.get("manifests", {}), chain, journal)
            if pmerr:
                return False, VerifierResult("REFUSE", pmerr), {}
            assert prov_man is not None
            svc = prov_man.get("service", {})
            if matched_prov["name"] != executor_cfg["name"] or svc.get("receipt_key") != executor_cfg["key"]:
                return False, VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH"), {}
        else:
            if leaf_gp["executor"]["name"] != executor_cfg["name"] or leaf_gp["executor"]["key"] != executor_cfg["key"]:
                return False, VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH"), {}

        return True, None, {
            "active_not_after_unix": active_not_after_unix,
            "iss_pin": iss_pin,
            "nrec": nrec,
            "root_recent_h": root_recent_h,
            "wstate": wstate,
            "ward_details": ward_details,
            "matched_parent_template": matched_parent_template,
            "journal_writes": journal_writes,
            "resolved_use_txid": resolved_use_txid,
            "contract_config_sha256": resolved_contract_cfg,
        }

    def commit_result(
        self,
        receipt_env: dict[str, Any],
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        *,
        invocation_id: str,
        grant_id: str,
        actual_quota_usage: dict[str, int] | None = None,
    ) -> VerifierResult:
        """Phase 2 of SPEC-06 §2.2: verify signed receipt, reconcile 1-to-1 strictly against durable reservation, idempotent on identical retry, ONE atomic settlement entry (+1 witness)."""
        ok_r, r_res = self._verify_object_wire(receipt_env, expected_type="seallink-receipt/1")
        if not ok_r:
            return VerifierResult("REFUSE", r_res)
        rp = r_res["payload"]
        if self.binding_profile is None or rp["network"] != self.pinned_network or rp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        if rp["executor_name"] != executor_cfg.get("name"):
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
        if rp["invocation_id"] != invocation_id or rp["grant_id"] != grant_id:
            return VerifierResult("REFUSE", "WIRE_MEMBER")
        ok_sig, scode = sl.verify_signature_set(
            sl.signing_digest(rp),
            r_res["signatures"],
            expected_policy={"m": 1, "pks": [executor_cfg["key"]]},
            obj_type="seallink-receipt/1",
        )
        if not ok_sig:
            return VerifierResult("REFUSE", scode)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)

        rcpt_caddr = sl.content_addr(r_res)

        # R1 #2 / G7-07 / M-4: Strict idempotency on retry with identical receipt_sha256 (0 writes! — BOTH terminal AND uncertain!);
        # refuse conflicting receipt or missing Phase-1 reservation (INVOKE_REPLAY); allow uncertain -> executed|refused reconciliation!
        res_rec: dict[str, Any] | None = None
        if invocation_id in journal.terminal_invocations:
            if journal.terminal_invocations[invocation_id].get("receipt_sha256") == rcpt_caddr:
                journal.receipt_store[rcpt_caddr] = copy.deepcopy(r_res)
                journal.receipts[invocation_id] = copy.deepcopy(r_res)
                return VerifierResult(
                    "ADMIT",
                    None,
                    outcome=rp["outcome"],
                    cached_receipt_content_addr=rcpt_caddr,
                    journal_writes=[],
                    details={"invocation_id": invocation_id, "receipt_sha256": rcpt_caddr, "idempotent_retry": True},
                )
        elif invocation_id in journal.unsettled_reservations:
            res_rec = journal.unsettled_reservations[invocation_id]
            prev_u_sha = res_rec.get("uncertain_receipt_sha256")
            if rp["outcome"] == "uncertain" and prev_u_sha is not None:
                if prev_u_sha == rcpt_caddr:
                    journal.receipt_store[rcpt_caddr] = copy.deepcopy(r_res)
                    return VerifierResult(
                        "ADMIT",
                        None,
                        outcome="uncertain",
                        cached_receipt_content_addr=rcpt_caddr,
                        journal_writes=[],
                        details={"invocation_id": invocation_id, "receipt_sha256": rcpt_caddr, "idempotent_retry": True},
                    )
                return VerifierResult("REFUSE", "INVOKE_REPLAY")
        if res_rec is None:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
        # H-7 / L-10: Action, single_use, and use_txid are derived STRICTLY from durable Phase-1 reservation!
        is_single_use = bool(res_rec.get("single_use", False))
        eff_use_txid = res_rec.get("use_txid")
        if (
            res_rec.get("grant_id") != grant_id
            or "action" not in res_rec
            or rp["action"] != res_rec["action"]
            or (is_single_use and (not isinstance(eff_use_txid, str) or not re.fullmatch(r"[0-9a-f]{64}", eff_use_txid)))
        ):
            return VerifierResult("REFUSE", "WIRE_MEMBER")
        durable_res_lines = res_rec.get("reservations", [])

        # R1 #2 / M-2 / L-12: Reconcile strictly 1-to-1 against durable reservation in verified receipt.payload.settlements[] order
        # with GLOBAL two-pass refusal precedence: Pass 1 checks ALL QUOTA_EXCEEDED overruns across all lines, Pass 2 checks ALL WIRE_MEMBER!
        rcpt_settlements = rp.get("settlements", [])
        if len(rcpt_settlements) != len(durable_res_lines):
            return VerifierResult("REFUSE", "WIRE_MEMBER")

        res_by_key: dict[tuple[str, int | None, str, str, str, str], dict[str, Any]] = {}
        reserved_qkeys: set[tuple[str, str, str, str]] = set()
        for ln in durable_res_lines:
            k = (ln["account"], ln.get("row_ordinal"), ln["quota_kind"], ln["resource"], ln["unit"], ln["window"])
            res_by_key[k] = ln
            reserved_qkeys.add((ln["quota_kind"], ln["resource"], ln["unit"], ln["window"]))

        # Normalize optional actual_quota_usage keys to collision-free 4-tuples (D17-B12), refusing ambiguous legacy strings
        norm_actual_usage: dict[tuple[str, str, str, str], int] | None = None
        if actual_quota_usage is not None:
            norm_actual_usage = {}
            str_to_tuples: dict[str, list[tuple[str, str, str, str]]] = {}
            for rk in reserved_qkeys:
                str_to_tuples.setdefault(f"{rk[0]}|{rk[1]}|{rk[2]}|{rk[3]}", []).append(rk)
            for raw_k, raw_v in actual_quota_usage.items():
                if isinstance(raw_k, (tuple, list)) and len(raw_k) == 4:
                    tk = (str(raw_k[0]), str(raw_k[1]), str(raw_k[2]), str(raw_k[3]))
                elif isinstance(raw_k, str):
                    matches = str_to_tuples.get(raw_k, [])
                    if not matches:
                        try:
                            tk = _normalize_qkey(raw_k)
                        except ValueError:
                            return VerifierResult("REFUSE", "WIRE_MEMBER")
                    elif len(matches) == 1:
                        tk = matches[0]
                    else:
                        return VerifierResult("REFUSE", "WIRE_MEMBER")
                else:
                    return VerifierResult("REFUSE", "WIRE_MEMBER")
                if tk in norm_actual_usage:
                    return VerifierResult("REFUSE", "WIRE_MEMBER")
                norm_actual_usage[tk] = int(raw_v)

        seen_keys: set[tuple[str, int | None, str, str, str, str]] = set()
        paired_lines: list[tuple[dict[str, Any], dict[str, Any], tuple[str, str, str, str]]] = []
        for rs in rcpt_settlements:
            k = (rs["account"], rs.get("row_ordinal"), rs["kind"], rs["resource"], rs["unit"], rs["window"])
            if k not in res_by_key or k in seen_keys:
                return VerifierResult("REFUSE", "WIRE_MEMBER")
            seen_keys.add(k)
            qkey = (rs["kind"], rs["resource"], rs["unit"], rs["window"])
            paired_lines.append((rs, res_by_key[k], qkey))

        # Pass 1 (M-2): Global QUOTA_EXCEEDED precedence across EVERY settlement line and actual_quota_usage entry!
        for rs, rln, qkey in paired_lines:
            res_amt = int(rln["amount"])
            set_amt = int(rs["settled"])
            if set_amt > res_amt:
                return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
            if norm_actual_usage is not None and qkey in norm_actual_usage:
                act_val = norm_actual_usage[qkey]
                if act_val < 0 or act_val > res_amt:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")

        # Pass 2 (M-2 / L-12): Extra actual_quota_usage keys, conservation arithmetic, meter match, and own-vs-row equality!
        if norm_actual_usage is not None:
            if any(qk not in reserved_qkeys for qk in norm_actual_usage):
                return VerifierResult("REFUSE", "WIRE_MEMBER")

        settled_by_qkey: dict[tuple[str, str, str, str], int] = {}
        settle_lines: list[dict[str, Any]] = []
        for rs, rln, qkey in paired_lines:
            res_amt = int(rln["amount"])
            rcpt_res = int(rs["reserved"])
            set_amt = int(rs["settled"])
            rel_amt = int(rs["released"])
            if (
                rcpt_res != res_amt
                or set_amt + rel_amt != res_amt
                or set_amt < 0
                or (rp["outcome"] == "uncertain" and rel_amt != 0)
                or (norm_actual_usage is not None and qkey in norm_actual_usage and norm_actual_usage[qkey] != set_amt)
                or (qkey in settled_by_qkey and settled_by_qkey[qkey] != set_amt)
            ):
                return VerifierResult("REFUSE", "WIRE_MEMBER")
            settled_by_qkey[qkey] = set_amt
            sln: dict[str, Any] = {
                "account": rln["account"],
                "bucket_id": rln["bucket_id"],
                "grant_id": rln["grant_id"],
                "quota_kind": rln["quota_kind"],
                "released": str(rel_amt),
                "resource": rln["resource"],
                "settled": str(set_amt),
                "unit": rln["unit"],
                "window": rln["window"],
            }
            if rln.get("row_ordinal") is not None:
                sln["row_ordinal"] = rln["row_ordinal"]
            settle_lines.append(sln)

        # M-5 / H-8: settlement.recorded_at is ALWAYS rp["recorded_at"] from the verified signed receipt!
        rec_ts = rp["recorded_at"]
        # Persist verified signed receipt blob FIRST before committing ONE atomic settlement entry (+1 witness)!
        journal.receipt_store[rcpt_caddr] = copy.deepcopy(r_res)
        set_body: dict[str, Any] = {
            "grant_id": grant_id,
            "invocation_id": invocation_id,
            "outcome": rp["outcome"],
            "receipt_sha256": rcpt_caddr,
            "recorded_at": rec_ts,
            "settlements": settle_lines,
        }
        # L-11: Record single_use_consumed ONCE across uncertain -> terminal reconciliation!
        if is_single_use and not res_rec.get("single_use_consumed_recorded", False):
            set_body["single_use_consumed"] = True
            set_body["use_txid"] = eff_use_txid
            set_body["closes_grant_id"] = grant_id
        jw_set, j_aerr = _append_journal_checked(journal, "settlement", set_body)
        if j_aerr is not None:
            return VerifierResult("REFUSE", j_aerr)
        assert jw_set is not None

        return VerifierResult(
            "ADMIT",
            None,
            outcome=rp["outcome"],
            cached_receipt_content_addr=rcpt_caddr,
            journal_writes=[jw_set],
            details={"invocation_id": invocation_id, "receipt_sha256": rcpt_caddr},
        )

    def verify_invocation(
        self,
        inv_env: dict[str, Any] | bytes,
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        *,
        use_txid: str | None = None,
        simulate_crash_before_settlement: bool = False,
        receipt_env_for_cache: dict[str, Any] | None = None,
        raw_message_bytes: bytes | None = None,
        actual_message_meta: dict[str, Any] | None = None,
        actual_quota_usage: dict[str, int] | None = None,
    ) -> VerifierResult:
        """Convenience wrapper executing Phase 1 (`admit_and_reserve`) and, when a verified receipt is provided, Phase 2 (`commit_result`)."""
        p1 = self.admit_and_reserve(
            inv_env,
            bundle,
            chain,
            journal,
            executor_cfg,
            use_txid=use_txid,
            raw_message_bytes=raw_message_bytes,
            actual_message_meta=actual_message_meta,
        )
        if p1.verdict != "ADMIT" or p1.details.get("cached_receipt"):
            return p1

        if simulate_crash_before_settlement:
            return VerifierResult(
                "UNCERTAIN",
                None,
                outcome="uncertain",
                journal_writes=p1.journal_writes,
                details={
                    **p1.details,
                    "crashed_in_effect_window": True,
                    "reservation_retained": True,
                    "unsettled_count": len(p1.details.get("reserved_ops", [])),
                },
            )

        if receipt_env_for_cache is not None:
            p2 = self.commit_result(
                receipt_env_for_cache,
                journal,
                executor_cfg,
                invocation_id=p1.details["invocation_id"],
                grant_id=p1.details["grant_id"],
                actual_quota_usage=actual_quota_usage,
            )
            if p2.verdict != "ADMIT":
                return p2
            return VerifierResult(
                "ADMIT",
                None,
                outcome=p2.outcome,
                cached_receipt_content_addr=p2.cached_receipt_content_addr,
                journal_writes=p1.journal_writes + p2.journal_writes,
                details={**p1.details, **p2.details},
            )

        return VerifierResult("ADMIT", None, outcome="reserved", journal_writes=p1.journal_writes, details=p1.details)

    # ------------------------------------------------------------------
    # SPEC-06 §5 Bearer Sessions, SPEC-07 §2 Migration, SPEC-07 §3 Federation (Decision 2A / 6B)
    # ------------------------------------------------------------------

    def verify_session_open(
        self,
        open_env: dict[str, Any] | bytes,
        bundle: dict[str, Any],
        chain: ChainView,
        journal: FencedJournal,
        executor_cfg: dict[str, Any],
        *,
        bearer_token: str | None = None,
    ) -> VerifierResult:
        """Verify seallink-session-open/1 (`open` | `extend` | `close`) via full SPEC-06 §4 backing-grant admission (2A, L3-18/38, D17-B13, L5-L11/M06)."""
        ok_o, o_res = self._verify_object_wire(open_env, expected_type="seallink-session-open/1")
        if not ok_o:
            return VerifierResult("REFUSE", o_res)
        open_env = o_res
        sp = o_res["payload"]
        cb_err = self._check_chain_binding(chain)
        if cb_err or sp["network"] != self.pinned_network or sp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        obs_err = self.check_chain_observation(chain, risk_class=2)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)

        op = sp["op"]
        if op == "open" and bearer_token is not None:
            if not isinstance(bearer_token, str) or not re.fullmatch(r"[0-9a-f]{64}", bearer_token):
                return VerifierResult("REFUSE", "SESSION_INVALID")
        # L3-18 / L5-L02: Unified closing-bracket decision clock!
        decision_now = self._decision_now(chain)
        if (
            sp["iat"] > decision_now
            or sp["exp"] <= decision_now
            or (op in ("open", "extend") and sp["exp"] > decision_now + 3600)
        ):
            return VerifierResult("REFUSE", "SESSION_INVALID")
        if sp["executor"].get("name") != executor_cfg.get("name") or sp["executor"].get("key") != executor_cfg.get("key"):
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")

        grants_by_id: dict[str, dict[str, Any]] = {}
        for g in bundle.get("grants", []):
            ok_g, rg = self._verify_object_wire(g, expected_type="seallink-grant/1")
            if not ok_g:
                return VerifierResult("REFUSE", rg)
            if rg["payload"]["network"] != self.pinned_network or rg["payload"]["genesis"] != self.pinned_genesis:
                return VerifierResult("REFUSE", "CHAIN_MISMATCH")
            grants_by_id[sl.object_id(rg["payload"])] = rg
        ppath = sp["proof_path"]
        root_gid = ppath[0]["grant_id"]
        grant_id = ppath[-1]["grant_id"]
        if root_gid not in grants_by_id or grant_id not in grants_by_id:
            return VerifierResult("REFUSE", "SESSION_INVALID")
        # L5-L11: Per-grant nonce scoping (+ legacy bare nonce fallback)
        if (grant_id, sp["nonce"]) in journal.nonces or sp["nonce"] in journal.nonces:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
        root_gp = grants_by_id[root_gid]["payload"]
        leaf_gp = grants_by_id[grant_id]["payload"]
        if "issuer" not in root_gp:
            return VerifierResult("REFUSE", "GRANT_NOT_DELEGABLE")

        # D18-B09 & D18-H01: Authenticate open_env signature BEFORE _verify_backing_grant_chain (zero pre-auth manifest-head writes or closures!)
        rcpt = leaf_gp["recipient"]
        eff_origins_s = (
            frozenset(executor_cfg["allowed_fido2_origins"])
            if executor_cfg.get("allowed_fido2_origins") is not None
            else self.allowed_fido2_origins
        )
        closed_by_issuer = False
        if rcpt["mode"] in ("key", "group"):
            exp_pol, req_spres = _recipient_expected_policy(rcpt)
            exp_hosts_so: frozenset[str] | None = None
            if exp_pol.get("alg") in sl.FIDO2_ALGS or any(
                isinstance(s, dict) and s.get("alg") in sl.FIDO2_ALGS
                for s in o_res.get("signatures", {}).get("sigs", [])
            ):
                exp_rp = executor_cfg.get("expected_rp_id") or self.expected_rp_id
                if not exp_rp or not sl.is_valid_rp_id(exp_rp) or exp_pol.get("rp_id") != exp_rp:
                    ok_s, scode = False, "WIRE_SIGNATURE"
                else:
                    exp_hosts_so = frozenset({exp_rp})
                    ok_s, scode = sl.verify_signature_set(
                        sl.signing_digest(sp),
                        o_res["signatures"],
                        expected_policy=exp_pol,
                        obj_type="seallink-session-open/1",
                        required_presence=req_spres,
                        allowed_origins=eff_origins_s,
                        expected_hosts=exp_hosts_so,
                    )
            else:
                ok_s, scode = sl.verify_signature_set(
                    sl.signing_digest(sp),
                    o_res["signatures"],
                    expected_policy=exp_pol,
                    obj_type="seallink-session-open/1",
                    required_presence=req_spres,
                    allowed_origins=eff_origins_s,
                )
        else:
            ok_s, scode = self._verify_named_recipient_auth(
                rcpt, o_res, "seallink-session-open/1", bundle, chain, journal, executor_cfg=executor_cfg
            )
        # op == "close" MAY also be signed by the root grant issuer's live link.grant policy (pre-verified before backing chain)!
        if not ok_s and op == "close" and isinstance(root_gp.get("issuer"), dict):
            iss_pin_c = root_gp["issuer"]
            nrec_c, nerr_c = self.resolve_name(
                iss_pin_c["name"],
                chain,
                expected_owner_policy=iss_pin_c["owner_policy"],
                expected_registration=iss_pin_c["registration"],
                allow_unresolved_voluntary_rebind=True,
            )
            if nerr_c is None and nrec_c is not None:
                iss_pol_c, iss_rerr_c = self.resolve_role_policy(nrec_c, "grant", o_res["signatures"].get("policy"))
                if iss_rerr_c is None and iss_pol_c is not None:
                    ok_s, scode = sl.verify_signature_set(
                        sl.signing_digest(sp), o_res["signatures"], expected_policy=iss_pol_c, obj_type="seallink-session-open/1"
                    )
                    if ok_s:
                        closed_by_issuer = True
        if not ok_s:
            return VerifierResult("REFUSE", scode)

        # Full SPEC-06 §4 Steps 6–10d backing-grant chain verification (strictly AFTER caller authentication!)
        local_action_profiles = executor_cfg.get("action_profiles") or {}
        ok_bg, err_bg, bg = self._verify_backing_grant_chain(
            ppath=ppath,
            grants_by_id=grants_by_id,
            bundle=bundle,
            chain=chain,
            journal=journal,
            executor_cfg=executor_cfg,
            local_action_profiles=local_action_profiles,
            act_meta=None,
            inv_action=None,
            inv_arguments=None,
            inv_caddr=None,
            use_txid=None,
            for_session_open=True,
        )
        if not ok_bg:
            assert err_bg is not None
            return err_bg
        if closed_by_issuer and bg["wstate"] is not None and bg["wstate"].get("capacity") == "ward":
            return VerifierResult("REFUSE", "WIRE_SIGNATURE")

        # Enforce session.exp <= active not_after_unix across root/leaf grant, contract, and framework!
        if op in ("open", "extend") and any(sp["exp"] > exp_u for exp_u in bg.get("active_not_after_unix", ())):
            return VerifierResult("REFUSE", "SESSION_INVALID")

        # Verify every capability on leaf_gp is registered, supported, allows bearer sessions, satisfies required_quotas/config_sha256, & target authority!
        matched_tpl_so = bg.get("matched_parent_template")
        for cap in leaf_gp.get("capabilities", []):
            c_act = cap["action"]
            c_meta = ACTION_PROFILES.get(c_act) or local_action_profiles.get(c_act)
            if c_meta is None or (executor_cfg.get("actions") is not None and c_act not in executor_cfg["actions"]):
                return VerifierResult("REFUSE", "INVOKE_ACTION_DENIED")
            if not c_meta.get("allows_bearer_session", False):
                return VerifierResult("REFUSE", "SESSION_INVALID")
            if c_meta.get("requires_contract", False) and "contract_id" not in leaf_gp:
                return VerifierResult("REFUSE", "GRANT_CONTRACT_REQUIRED")
            if c_act == "agent/session" and bg.get("contract_config_sha256") is None:
                return VerifierResult("REFUSE", "CONTRACT_CONFIG_MISMATCH")
            if c_meta.get("mechanical", True) and any("terms_text" in grants_by_id[pe["grant_id"]]["payload"] for pe in ppath):
                return VerifierResult("REFUSE", "GRANT_TEXT_FORBIDDEN")
            cap_quotas = cap.get("quotas", [])
            # D18-H02: On depth-2 child grant, enforce required_quotas on narrowing parent template capabilities too!
            parent_qkeys_so: set[tuple[str, str, str, str]] = set()
            if len(ppath) == 2 and matched_tpl_so is not None:
                for pcap_so in matched_tpl_so.get("capabilities", []):
                    if self._capability_narrows(cap, pcap_so):
                        for pq_so in pcap_so.get("quotas", []):
                            parent_qkeys_so.add((pq_so["kind"], pq_so["resource"], pq_so["unit"], pq_so["window"]))
            for rq in c_meta.get("required_quotas", []):
                exp_res = cap["target"] if rq.get("resource") == "{target}" else rq.get("resource")
                has_cap_req = any(
                    q.get("kind") == rq["kind"]
                    and q.get("unit") == rq["unit"]
                    and (exp_res is None or q.get("resource") == exp_res)
                    for q in cap_quotas
                )
                has_sess_req = op == "close" or any(
                    q.get("kind") == rq["kind"]
                    and q.get("unit") == rq["unit"]
                    and (exp_res is None or q.get("resource") == exp_res)
                    for q in sp.get("quotas", [])
                )
                if not has_cap_req or not has_sess_req:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
                if len(ppath) == 2:
                    has_parent_req_so = any(
                        pk[0] == rq["kind"]
                        and pk[2] == rq["unit"]
                        and (exp_res is None or pk[1] == exp_res)
                        for pk in parent_qkeys_so
                    )
                    if not has_parent_req_so:
                        return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
            t_err = self._check_target_authority(
                cap["target"],
                c_meta,
                bg["iss_pin"],
                bg["nrec"],
                leaf_gp,
                bundle,
                chain,
                journal,
                executor_cfg,
                wstate=bg["wstate"],
                ward_details=bg["ward_details"],
            )
            if t_err is not None:
                return VerifierResult("REFUSE", t_err)

        # Verify session quotas <= backing grant quotas (enforcing check_whole_parent_budget_r85 & deducting delegate.pools on depth-1 root, D18-H02, L5-M06) & non-widening / non-expired extend (L3-38)!
        del_pool_res: dict[tuple[str, str, str, str], int] = {}
        if len(ppath) == 1 and "delegate" in leaf_gp:
            ok_r85_so, _ = sl.check_whole_parent_budget_r85(leaf_gp["delegate"], parent_capabilities=leaf_gp["capabilities"])
            if not ok_r85_so:
                return VerifierResult("REFUSE", "GRANT_CHILD_WIDER")
            for pq_d in leaf_gp["delegate"].get("pools", []):
                del_pool_res[(pq_d["kind"], pq_d["resource"], pq_d["unit"], pq_d["window"])] = int(pq_d["max"])
        grant_q_caps: dict[tuple[str, str, str, str], int] = {}
        for cap in leaf_gp.get("capabilities", []):
            for q in cap.get("quotas", []):
                k = (q["kind"], q["resource"], q["unit"], q["window"])
                eff_max = max(0, int(q["max"]) - del_pool_res.get(k, 0))
                grant_q_caps[k] = max(grant_q_caps.get(k, 0), eff_max)
        quotas_ok = all(
            (sq["kind"], sq["resource"], sq["unit"], sq["window"]) in grant_q_caps
            and int(sq["max"]) <= grant_q_caps[(sq["kind"], sq["resource"], sq["unit"], sq["window"])]
            for sq in sp.get("quotas", [])
        )
        sid = sl.object_id(sp) if op == "open" else sp["session_id"]
        existing = journal.sessions_by_id.get(sid)
        state_ok = (
            (sid not in journal.sessions_by_id)
            if op == "open"
            else (
                existing is not None
                and not existing.get("closed")
                and existing.get("grant_id") == grant_id
                and existing.get("slot_binding") == sp["slot_binding"]
                and (op != "extend" or decision_now < existing.get("exp", 0))
            )
        )
        # Non-widening extend: cannot increase quota ceilings or drop previously configured session quotas!
        if state_ok and op == "extend" and existing is not None:
            prev_q = {
                (q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"])
                for q in existing.get("quotas", [])
            }
            new_q = {
                (q["kind"], q["resource"], q["unit"], q["window"]): int(q["max"])
                for q in sp.get("quotas", [])
            }
            if any(k not in new_q or new_q[k] > v for k, v in prev_q.items()):
                quotas_ok = False
        if not quotas_ok or not state_ok:
            return VerifierResult("REFUSE", "SESSION_INVALID")

        # Persist ONE atomic `session-state` journal entry carrying nonce AND (on open) CSPRNG token_sha256!
        body: dict[str, Any] = {
            "expires_at": sp["exp"],
            "grant_id": grant_id,
            "nonce": sp["nonce"],
            "op": op,
            "recorded_at": decision_now,
            "session_id": sid,
            "slot_binding": sp["slot_binding"],
        }
        if "quotas" in sp:
            body["quotas"] = sp["quotas"]
        t_hash: str | None = None
        if op == "open":
            tok = bearer_token if bearer_token is not None else secrets.token_hex(32)
            t_hash = sl.sha256(tok.encode("utf-8")).hex()
            body["token_sha256"] = t_hash
            body["proof_path"] = copy.deepcopy(ppath)
            if bg.get("root_recent_h") is not None:
                body["root_recent_height"] = int(bg["root_recent_h"])
        jw, j_aerr = _append_journal_checked(journal, "session-state", body)
        if j_aerr is not None:
            return VerifierResult("REFUSE", j_aerr)
        assert jw is not None
        if op == "open":
            return VerifierResult(
                "ADMIT",
                None,
                outcome="executed",
                journal_writes=[jw],
                details={"bearer_token": tok, "session_id": sid, "token_sha256": t_hash},
            )
        return VerifierResult("ADMIT", None, outcome="executed", journal_writes=[jw], details={"session_id": sid, "op": op})

    def _validate_session_contract_env(
        self,
        contract_env: dict[str, Any] | bytes | None,
        expected_cid: str,
        chain: ChainView,
        journal: FencedJournal,
    ) -> dict[str, Any] | None:
        """Validate a mandatory contract or framework contract envelope, live seal, and closing-bracket window for bearer sessions (H-10, L3-18/19)."""
        if (
            contract_env is None
            or journal.lookup_closure({"subject_id": expected_cid, "subject_kind": "contract"}, legacy_key=expected_cid) is not None
        ):
            return None
        ok_c, rc = self._verify_object_wire(contract_env, expected_type="seallink-contract/1")
        if (
            not ok_c
            or rc["network"] != self.pinned_network
            or rc["genesis"] != self.pinned_genesis
            or sl.object_id(rc) != expected_cid
            or "seal" not in rc
            or self.evaluate_seal(rc["seal"], chain, required_depth=1, journal=journal, subject_id=expected_cid, subject_kind="contract")[1] is not None
        ):
            return None
        cw = rc["window"]
        decision_now = self._decision_now(chain)
        if (
            chain.tip_height < cw["not_before_height"]
            or ("not_after_height" in cw and chain.tip_height >= cw["not_after_height"])
            or ("not_after_unix" in cw and decision_now >= cw["not_after_unix"])
        ):
            return None
        return rc

    def _verify_issuance_anchor_live(
        self,
        grant_env: dict[str, Any],
        pe: dict[str, Any],
        chain: ChainView,
        *,
        recent_height: int,
        allow_batch: bool = True,
        nrec: dict[str, Any] | None = None,
    ) -> str | None:
        """Re-verify confirmed active-chain 0x01/0x02 issuance anchor returning exact refusal code or None on valid (SPEC-06 §5, SPEC-07 §3, B1-21, L3-21/42)."""
        gp = grant_env["payload"]
        gid = sl.object_id(gp)
        rev = gp.get("revocation", {})
        itx = chain.get_tx(pe.get("issuance_txid")) if isinstance(pe.get("issuance_txid"), str) else None
        dec_i = self._decode_opreturn_tx(itx, chain=chain, require_confirmed=False)
        if dec_i is None or itx is None:
            return "CHAIN_FRAME_INVALID"
        iss_prep: dict[str, Any] = {
            "genesis": gp["genesis"],
            "grant_content_addr": sl.content_addr(grant_env),
            "grant_id": gid,
            "type": "seallink-issuance/1",
        }
        if "contract_id" in gp:
            iss_prep["contract_id"] = gp["contract_id"]
        exp_digest = sl.signing_digest(iss_prep).hex()
        if dec_i["action"] == "0x01":
            if dec_i["commitment"] != exp_digest:
                return "CHAIN_FRAME_INVALID"
        elif dec_i["action"] == "0x02" and allow_batch:
            bp = pe.get("batch_proof")
            if not isinstance(bp, dict) or bp.get("leaf_digest") != exp_digest or bp.get("root") != dec_i["commitment"] or not sl.verify_merkle_proof(bp):
                return "CHAIN_FRAME_INVALID"
        else:
            return "CHAIN_FRAME_INVALID"
        r_h = recent_height
        a_h = self._tx_confirmed_height(itx, chain)
        seal_obj = rev["seal"]
        seal_tx = chain.get_tx(seal_obj["txid"])
        linkage_op = (seal_obj["txid"], seal_obj["vout"] + 1)
        if a_h is not None:
            # B1-21: Strictly r_h < a_h <= r_h + recency_k -> CHAIN_RECENCY_INVALID (even when A == R!)
            if not (r_h < a_h <= r_h + self.recency_k):
                return "CHAIN_RECENCY_INVALID"
            # D18-DEC-4: Fail closed CHAIN_TX_CONSTRUCTION whenever ANY non-linkage funding input of A or T lacks verified confirmed prevout height < a_h!
            for inp_i in itx.get("inputs", []):
                if not isinstance(inp_i, dict) or not isinstance(inp_i.get("prev_txid"), str):
                    return "CHAIN_TX_CONSTRUCTION"
                ptx_i = chain.get_tx(inp_i["prev_txid"])
                if ptx_i is None:
                    return "CHAIN_TX_CONSTRUCTION"
                ph_i = self._tx_confirmed_height(ptx_i, chain)
                pv_i = inp_i.get("prev_vout")
                is_linkage = (inp_i["prev_txid"], pv_i) == linkage_op
                is_batch_sib_linkage = (
                    not is_linkage
                    and dec_i["action"] == "0x02"
                    and isinstance(pv_i, int)
                    and not isinstance(pv_i, bool)
                    and pv_i >= 1
                    and chain.get_output(inp_i["prev_txid"], pv_i - 1) is not None
                    and self._tx_satisfies_witness_w(ptx_i, chain)
                )
                if is_linkage or is_batch_sib_linkage:
                    if ph_i is None or ph_i > a_h:
                        return "CHAIN_TX_CONSTRUCTION"
                else:
                    if ph_i is None or ph_i >= a_h:
                        return "CHAIN_TX_CONSTRUCTION"
            if seal_tx is None:
                return "CHAIN_TX_CONSTRUCTION"
            for tinp in seal_tx.get("inputs", []):
                if not isinstance(tinp, dict) or not isinstance(tinp.get("prev_txid"), str):
                    return "CHAIN_TX_CONSTRUCTION"
                ptx_t = chain.get_tx(tinp["prev_txid"])
                ph_t = self._tx_confirmed_height(ptx_t, chain)
                if ph_t is None or ph_t >= a_h:
                    return "CHAIN_TX_CONSTRUCTION"
            if nrec is not None:
                iss_upd_at_a = [
                    u["confirmed_height"]
                    for u in nrec.get("updates", [])
                    if u.get("confirmed_height") is not None and u["confirmed_height"] <= a_h
                ]
                if iss_upd_at_a and gp["not_after_height"] > max(iss_upd_at_a) + self._name_expiry_blocks(chain):
                    return "GRANT_WINDOW_CLOSED"
        itx_in_ops = {(i["prev_txid"], i["prev_vout"]) for i in itx.get("inputs", []) if isinstance(i, dict)}
        if (
            rev.get("mode") != "seal"
            or rev.get("construction") != "W"
            or not self._tx_satisfies_witness_w(itx, chain)
            or seal_tx is None
            or not self._tx_satisfies_witness_w(seal_tx, chain)
            or (seal_obj["txid"], seal_obj["vout"]) in itx_in_ops
            or linkage_op not in itx_in_ops
        ):
            return "CHAIN_TX_CONSTRUCTION"
        req_d = max(gp.get("min_depth", 1), self.operator_min_depth)
        if a_h is None or (chain.tip_height - a_h + 1) < req_d:
            return "CHAIN_DEPTH_INSUFFICIENT"
        return None

    def _validate_session_backing_grant(
        self,
        gid: str,
        grant_env: dict[str, Any] | bytes | None,
        parent_grant_env: dict[str, Any] | bytes | None,
        chain: ChainView,
        journal: FencedJournal,
        contract_env: dict[str, Any] | bytes | None = None,
        framework_contract_env: dict[str, Any] | bytes | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        proof_path: list[dict[str, Any]] | None = None,
        root_recent_height: int | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None]:
        """Online live SPEC-06 §4 re-check of a bearer session's backing grant (L3-18/19/21/33/36/50, D17-B02)."""
        fail = (None, None, None, None, None, None, None, None)
        if grant_env is None:
            return fail
        decision_now = self._decision_now(chain)
        ok_g, rg = self._verify_object_wire(grant_env, expected_type="seallink-grant/1")
        gp = rg["payload"] if (ok_g and sl.object_id(rg["payload"]) == gid) else None
        if (
            gp is None
            or gp["network"] != self.pinned_network
            or gp["genesis"] != self.pinned_genesis
            or gp["revocation"]["mode"] != "seal"
            or gp["revocation"]["kind"] != "revocable"
            or not (gp["not_before_height"] <= chain.tip_height < gp["not_after_height"])
            or ("not_after_unix" in gp and decision_now >= gp["not_after_unix"])
        ):
            return fail

        # When backing grant binds contract_id, contract_env (and framework_contract_env if present) is MANDATORY!
        parsed_contract: dict[str, Any] | None = None
        if "contract_id" in gp:
            rc = self._validate_session_contract_env(contract_env, gp["contract_id"], chain, journal)
            if rc is None:
                return fail
            if "framework_id" in rc and self._validate_session_contract_env(framework_contract_env, rc["framework_id"], chain, journal) is None:
                return fail
            parsed_contract = rc

        s_op = {"txid": gp["revocation"]["seal"]["txid"], "vout": gp["revocation"]["seal"]["vout"]}
        leaf_req_depth = max(gp.get("min_depth", 1), self.operator_min_depth)
        if journal.lookup_closure({"outpoint": s_op, "subject_kind": "seal"}, legacy_key=_outpoint_key(s_op)) is not None:
            return fail
        _, s_serr, _ = self.evaluate_seal(
            gp["revocation"]["seal"], chain, required_depth=leaf_req_depth, journal=journal, subject_id=gid, subject_kind="grant"
        )
        if s_serr is not None:
            return (None, None, None, None, None, None, None, s_serr if s_serr.startswith("JOURNAL_") else None)

        parent_gp: dict[str, Any] | None = None
        parent_gid: str | None = None
        matched_parent_template: dict[str, Any] | None = None
        root_env = rg
        root_gp = gp
        if "parent" in gp:
            parent_gid = gp["parent"]["grant_id"]
            row_ord = gp["parent"]["ordinal"]
            if (
                parent_grant_env is None
                or journal.lookup_closure({"subject_id": parent_gid, "subject_kind": "grant"}, legacy_key=parent_gid) is not None
                or journal.lookup_closure({"grant_id": parent_gid, "ordinal": row_ord, "subject_kind": "row"}, legacy_key=f"{parent_gid}:{row_ord}") is not None
            ):
                return fail
            ok_pg, rpg = self._verify_object_wire(parent_grant_env, expected_type="seallink-grant/1")
            if not ok_pg or sl.object_id(rpg["payload"]) != parent_gid:
                return fail
            parent_gp = rpg["payload"]
            if (
                parent_gp["network"] != self.pinned_network
                or parent_gp["genesis"] != self.pinned_genesis
                or "delegate" not in parent_gp
                or not (parent_gp["not_before_height"] <= chain.tip_height < parent_gp["not_after_height"])
                or ("not_after_unix" in parent_gp and decision_now >= parent_gp["not_after_unix"])
            ):
                return fail
            if parent_gp["revocation"]["mode"] == "seal":
                p_op = {"txid": parent_gp["revocation"]["seal"]["txid"], "vout": parent_gp["revocation"]["seal"]["vout"]}
                parent_req_depth = max(parent_gp.get("min_depth", 1), self.operator_min_depth)
                if journal.lookup_closure({"outpoint": p_op, "subject_kind": "seal"}, legacy_key=_outpoint_key(p_op)) is not None:
                    return fail
                _, p_serr, _ = self.evaluate_seal(
                    parent_gp["revocation"]["seal"], chain, required_depth=parent_req_depth, journal=journal, subject_id=parent_gid, subject_kind="grant"
                )
                if p_serr is not None:
                    return (None, None, None, None, None, None, None, p_serr if p_serr.startswith("JOURNAL_") else None)
            cur_ord = 0
            matched_group = None
            stop_outpoint = None
            for gspec in parent_gp["delegate"]["groups"]:
                for rng in gspec["ranges"]:
                    if cur_ord + 1 <= row_ord <= cur_ord + rng["count"]:
                        offset = row_ord - cur_ord - 1
                        matched_group = gspec
                        if "stop_txid" in rng:
                            stop_outpoint = {
                                "txid": rng["stop_txid"],
                                "vout": rng["stop_first"] + offset,
                                "script_policy": rng["stop_script_policy"],
                            }
                        break
                    cur_ord += rng["count"]
                if matched_group is not None:
                    break
            if matched_group is None:
                return fail
            # L3-36 + L3-50: Enforce max(parent_gp.min_depth, operator_min_depth) via evaluate_seal + fenced closure!
            if stop_outpoint is not None:
                req_stop_d = max(parent_gp.get("min_depth", 1), self.operator_min_depth)
                _, serr_st, _ = self.evaluate_seal(stop_outpoint, chain, required_depth=req_stop_d, journal=None)
                if serr_st == "SEAL_SPENT":
                    sout_sp = chain.get_output(stop_outpoint["txid"], stop_outpoint["vout"]) or {}
                    _, jcerr_s = _record_closure_checked(
                        journal,
                        {"grant_id": parent_gid, "ordinal": row_ord, "subject_kind": "row"},
                        "GRANT_ROW_STOPPED",
                        observed_at=decision_now,
                        observed_height=chain.tip_height,
                        spend_txid=sout_sp.get("spent_by_txid", "0" * 64),
                    )
                    return (None, None, None, None, None, None, None, jcerr_s)
                if serr_st is not None:
                    return fail
            # L3-33: Return matched template so verify_bearer_session filters parent_row_caps strictly by (action, target)!
            matched_parent_template = matched_group["template"]
            root_env = rpg
            root_gp = parent_gp

        iss_pin = root_gp.get("issuer")
        if not isinstance(iss_pin, dict):
            return fail
        iss_name = iss_pin["name"]
        recent_heights_by_gid: dict[str, int] = {}
        for g_id_chk, g_chk in ([(parent_gid, root_gp), (gid, gp)] if ("parent" in gp and parent_gid is not None) else [(gid, root_gp)]):
            g_rh = chain.raw.get("blocks", {}).get(g_chk["recent_block"])
            if g_rh is None or g_chk["not_before_height"] < g_rh:
                return fail
            recent_heights_by_gid[g_id_chk] = int(g_rh)
        root_recent_h = recent_heights_by_gid[parent_gid if ("parent" in gp and parent_gid is not None) else gid]
        if root_recent_height is not None and root_recent_h != int(root_recent_height):
            return fail
        presented_rpol = iss_pin.get("role_policy") or (
            root_env.get("signatures", {}).get("policy")
            if isinstance(root_env.get("signatures"), dict)
            else None
        )
        if isinstance(presented_rpol, dict):
            role_subj_bs = {
                "name": iss_name,
                "policy_sha256": _policy_sha256(presented_rpol),
                "registration": iss_pin["registration"],
                "role": "grant",
                "subject_kind": "role",
            }
            role_cl_comp = journal.lookup_closure(role_subj_bs, cause="CRED_ISSUER_CLOSED")
            if role_cl_comp is not None:
                ex_hc = role_cl_comp.get("subject", {}).get("cutoff_height")
                if ex_hc is None or chain.tip_height >= int(ex_hc):
                    return fail
            role_cl_rot = journal.lookup_closure(role_subj_bs, cause="NAME_ROLE_CHANGED")
            if role_cl_rot is not None:
                ex_rbh = role_cl_rot.get("subject", {}).get("retired_before_height")
                if ex_rbh is None or root_recent_h < int(ex_rbh):
                    return fail

        nrec, nerr = self.resolve_name(
            iss_name,
            chain,
            expected_owner_policy=iss_pin["owner_policy"],
            expected_registration=iss_pin["registration"],
            allow_unresolved_voluntary_rebind=True,
        )
        if nerr or nrec is None:
            return fail

        if isinstance(proof_path, list) and proof_path:
            exp_chain = (
                [(parent_gid, root_env, True, nrec), (gid, rg, False, None)]
                if ("parent" in gp and parent_gid is not None)
                else [(gid, rg, True, nrec)]
            )
            if len(proof_path) != len(exp_chain) or any(
                pe.get("grant_id") != e_gid
                or self._verify_issuance_anchor_live(
                    e_env, pe, chain, recent_height=recent_heights_by_gid[e_gid], allow_batch=allow_b, nrec=e_nrec
                )
                is not None
                for pe, (e_gid, e_env, allow_b, e_nrec) in zip(proof_path, exp_chain)
            ):
                return fail

        # D17-B02: No registered_bindings! Detect origin from history or presented origin_bundle only.
        hist_oid = nrec.get("_historical_origin_id")
        if not hist_oid and isinstance(origin_bundle, dict):
            ob_nb = origin_bundle.get("name_binding")
            ob_op = origin_bundle.get("origin", {}).get("payload") if isinstance(origin_bundle.get("origin"), dict) else None
            if (
                isinstance(ob_nb, dict)
                and ob_nb.get("registration") == iss_pin["registration"]
                and isinstance(ob_op, dict)
                and ob_op.get("type") == "seallink-origin/1"
            ):
                try:
                    hist_oid = sl.object_id(ob_op)
                except Exception:
                    pass
        if not hist_oid and nrec.get("_voluntary_rebinds"):
            return fail
        wstate: dict[str, Any] | None = None
        if hist_oid:
            ob_iss = self._pick_origin_bundle_for_oid(hist_oid, origin_bundle, origin_bundles_by_oid)
            wstate, oerr = self.verify_origin_and_status(ob_iss, chain, journal=journal)
            if oerr or wstate is None:
                return (None, None, None, None, None, None, None, oerr if (oerr and oerr.startswith("JOURNAL_")) else None)
            if not _name_pin_equal(wstate.get("effective_binding", wstate["binding"]), iss_pin):
                return fail
            if wstate["capacity"] == "ward":
                ok_wa, wa_err, _ = self.verify_ward_approvals(
                    root_env, wstate, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
                )
                if not ok_wa:
                    return (None, None, None, None, None, None, None, wa_err if (wa_err and wa_err.startswith("JOURNAL_")) else None)
        if wstate is None or wstate["capacity"] != "ward":
            if isinstance(presented_rpol, dict):
                min_hc_pre = self._policy_compromised_cutoff(nrec, iss_pin, "grant", presented_rpol, chain)
                if min_hc_pre is not None:
                    _, jcerr_c = _record_closure_checked(
                        journal,
                        {
                            "cutoff_height": min_hc_pre,
                            "name": iss_name,
                            "policy_sha256": _policy_sha256(presented_rpol),
                            "registration": iss_pin["registration"],
                            "role": "grant",
                            "subject_kind": "role",
                        },
                        "CRED_ISSUER_CLOSED",
                        observed_at=decision_now,
                        observed_height=chain.tip_height,
                    )
                    return (None, None, None, None, None, None, None, jcerr_c)
            rpol, rerr = self.resolve_role_policy(nrec, "grant", iss_pin.get("role_policy"), recent_block_height=root_recent_h)
            if rerr:
                if rerr == "NAME_ROLE_CHANGED":
                    hist_pol = self._resolve_historical_role_policy(nrec, "grant", iss_pin.get("role_policy"), at_height=root_recent_h)
                    if hist_pol is not None:
                        ok_hist, _ = sl.verify_signature_set(
                            sl.signing_digest(root_gp),
                            root_env.get("signatures", {}),
                            expected_policy=hist_pol,
                            obj_type="seallink-grant/1",
                        )
                        if ok_hist:
                            rbh = self._first_role_change_height(nrec, "grant", root_recent_h, chain)
                            rot_subj: dict[str, Any] = {
                                "name": iss_name,
                                "policy_sha256": _policy_sha256(hist_pol),
                                "registration": iss_pin["registration"],
                                "role": "grant",
                                "subject_kind": "role",
                            }
                            if rbh is not None:
                                rot_subj["retired_before_height"] = rbh
                            _, jcerr_r = _record_closure_checked(
                                journal,
                                rot_subj,
                                "NAME_ROLE_CHANGED",
                                observed_at=decision_now,
                                observed_height=chain.tip_height,
                            )
                            return (None, None, None, None, None, None, None, jcerr_r)
                return fail
            assert rpol is not None
            ok_rs, _ = sl.verify_signature_set(
                sl.signing_digest(root_gp),
                root_env.get("signatures", {}),
                expected_policy=rpol,
                obj_type="seallink-grant/1",
            )
            if not ok_rs:
                return fail

        return gp, parent_gp, parent_gid, matched_parent_template, nrec, parsed_contract, wstate, None

    def verify_bearer_session(
        self,
        token: str,
        slot_binding: str,
        chain: ChainView,
        journal: FencedJournal,
        *,
        grant_env: dict[str, Any] | bytes | None = None,
        parent_grant_env: dict[str, Any] | bytes | None = None,
        contract_env: dict[str, Any] | bytes | None = None,
        framework_contract_env: dict[str, Any] | bytes | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        action: str | None = None,
        target: str | None = None,
        arguments: dict[str, Any] | None = None,
        actual_message_meta: dict[str, Any] | None = None,
        executor_cfg: dict[str, Any] | None = None,
        disclosed_clauses: dict[str, Any] | None = None,
    ) -> VerifierResult:
        """Per-use bearer session verification (D17-H21, D17-H01, D17-B12, L3-18/19/20/22/33/36/42/48/49/50, L5-M06)."""
        if "bearer-sessions" not in self.enabled_modules:
            return VerifierResult("REFUSE", "ACTION_UNSUPPORTED")
        local_action_profiles = (executor_cfg.get("action_profiles") or {}) if isinstance(executor_cfg, dict) else {}
        act_meta = (ACTION_PROFILES.get(action) or local_action_profiles.get(action)) if isinstance(action, str) else None
        risk_cls = act_meta["risk_class"] if act_meta is not None else 1
        obs_err = self.check_chain_observation(chain, risk_class=risk_cls)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        # Strictly enforce 64 lowercase hexadecimal ASCII bearer token format!
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
            return VerifierResult("REFUSE", "SESSION_INVALID")
        decision_now = self._decision_now(chain)
        t_hash = sl.sha256(token.encode("utf-8")).hex()
        sess = None
        for k_hash, s_obj in journal.sessions.items():
            if hmac.compare_digest(k_hash, t_hash):
                sess = s_obj
                break
        gid = sess.get("grant_id") if sess else None
        sess_ok = (
            bool(sess)
            and not sess.get("closed")
            and sess.get("slot_binding") == slot_binding
            and decision_now < sess.get("exp", 0)
            and bool(gid)
            and journal.lookup_closure({"subject_id": gid, "subject_kind": "grant"}, legacy_key=gid) is None
        )
        gp, parent_gp, parent_gid, matched_parent_template, root_nrec, parsed_contract, wstate, hard_err = (
            self._validate_session_backing_grant(
                gid,
                grant_env,
                parent_grant_env,
                chain,
                journal,
                contract_env=contract_env,
                framework_contract_env=framework_contract_env,
                origin_bundle=origin_bundle,
                origin_bundles_by_oid=origin_bundles_by_oid,
                proof_path=sess.get("proof_path") if isinstance(sess, dict) else None,
                root_recent_height=sess.get("root_recent_height") if isinstance(sess, dict) else None,
            )
            if (sess_ok and gid is not None)
            else (None, None, None, None, None, None, None, None)
        )
        if hard_err is not None:
            return VerifierResult("REFUSE", hard_err)
        if (
            gp is None
            or not isinstance(action, str)
            or act_meta is None
            or not act_meta.get("allows_bearer_session", False)
            or not isinstance(target, str)
            or not isinstance(arguments, dict)
        ):
            return VerifierResult("REFUSE", "SESSION_INVALID")
        assert sess is not None and gid is not None
        # D17-H21 / L3-12: Mandatory executor_cfg (fail closed GRANT_EXECUTOR_MISMATCH if omitted!)
        if not isinstance(executor_cfg, dict):
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
        # L3-48: Mechanical text ban across leaf AND parent grant!
        if act_meta.get("mechanical", True) and ("terms_text" in gp or (parent_gp is not None and "terms_text" in parent_gp)):
            return VerifierResult("REFUSE", "GRANT_TEXT_FORBIDDEN")

        eff_manifests = presented_manifests or {}
        if "executor_ref" in gp:
            assert root_nrec is not None
            eref = gp["executor_ref"]
            holder_man, merr = self.resolve_manifest(eref["provider_of"], root_nrec, eff_manifests, chain, journal)
            if merr:
                return VerifierResult("REFUSE", merr)
            assert holder_man is not None
            matched_prov = next(
                (pe_p["provider"] for pe_p in holder_man.get("providers", []) if pe_p["service_type"] == eref["service_type"] and pe_p["label"] == eref["label"]),
                None,
            )
            if matched_prov is None:
                return VerifierResult("REFUSE", "SERVICE_PROVIDER_UNBOUND")
            prov_rec, perr = self.resolve_name(
                matched_prov["name"],
                chain,
                expected_owner_policy=matched_prov["owner_policy"],
                expected_registration=matched_prov["registration"],
                allow_unresolved_voluntary_rebind=(origin_bundle is not None or bool(origin_bundles_by_oid)),
            )
            if perr:
                return VerifierResult("REFUSE", perr)
            assert prov_rec is not None
            # D17-B04: Unconditional origin/ward/end gate on executor_ref provider!
            rb_err_p = self._verify_rebound_pin(
                prov_rec,
                matched_prov,
                origin_bundle,
                chain,
                journal,
                origin_bundles_by_oid=origin_bundles_by_oid,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err_p:
                return VerifierResult("REFUSE", rb_err_p)
            prov_man, pmerr = self.resolve_manifest(matched_prov["name"], prov_rec, eff_manifests, chain, journal)
            if pmerr:
                return VerifierResult("REFUSE", pmerr)
            assert prov_man is not None
            if matched_prov["name"] != executor_cfg.get("name") or prov_man.get("service", {}).get("receipt_key") != executor_cfg.get("key"):
                return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
            # Also enforce target authority (including mailbox_bindings + executor_ref.label) on executor_ref bearer uses!
            root_iss_pin = (parent_gp or gp)["issuer"]
            t_err_bs = self._check_target_authority(
                target, act_meta, root_iss_pin, root_nrec, gp, {"manifests": eff_manifests}, chain, journal, executor_cfg, wstate=wstate
            )
            if t_err_bs is not None:
                return VerifierResult("REFUSE", t_err_bs)
        elif "executor" in gp:
            if gp["executor"]["name"] != executor_cfg.get("name") or gp["executor"]["key"] != executor_cfg.get("key"):
                return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
            # D17-H21 / L3-12: Unconditionally re-verify mailbox_owner / station_host target authority (presented_manifests=None -> {})!
            if root_nrec is not None:
                root_iss_pin = (parent_gp or gp)["issuer"]
                t_err_bs = self._check_target_authority(
                    target, act_meta, root_iss_pin, root_nrec, gp, {"manifests": eff_manifests}, chain, journal, executor_cfg, wstate=wstate
                )
                if t_err_bs is not None:
                    return VerifierResult("REFUSE", t_err_bs)

        # Enforce profile args_schema, exact target match, and ALL 7-predicate where + mail/read actual_message_meta checks!
        if self.enforce_schemas and "args_schema" in act_meta:
            aerr = validate_against_schema(act_meta["args_schema"], arguments, require_jsonschema=self.require_jsonschema)
            if aerr is not None:
                return VerifierResult("REFUSE", aerr)

        sid = sess["session_id"]
        matched_cap: dict[str, Any] | None = None
        for cap in gp.get("capabilities", []):
            if cap["action"] != action or cap["target"] != target:
                continue
            if self._match_capability_where(action, cap, arguments, actual_message_meta):
                matched_cap = cap
                break
        if matched_cap is None:
            return VerifierResult("REFUSE", "INVOKE_CONSTRAINT_FAILED")

        # D18-H02: Build parent_row_caps strictly from pcaps satisfying _capability_narrows(matched_cap, pcap)!
        parent_row_caps: dict[tuple[str, str, str, str], int] = {}
        if "parent" in gp and matched_parent_template is not None:
            for pcap in matched_parent_template.get("capabilities", []):
                if self._capability_narrows(matched_cap, pcap):
                    for pq in pcap.get("quotas", []):
                        pk_t = (pq["kind"], pq["resource"], pq["unit"], pq["window"])
                        parent_row_caps[pk_t] = max(parent_row_caps.get(pk_t, 0), int(pq["max"]))

        # Enforce mandatory profile required_quotas on matched_cap, session.quotas, AND depth-2 parent_row_caps (D17-H01)!
        for rq in act_meta.get("required_quotas", []):
            exp_res = target if rq.get("resource") == "{target}" else rq.get("resource")
            has_cap_req = any(
                q.get("kind") == rq["kind"]
                and q.get("unit") == rq["unit"]
                and (exp_res is None or q.get("resource") == exp_res)
                for q in matched_cap.get("quotas", [])
            )
            has_sess_req = any(
                q.get("kind") == rq["kind"]
                and q.get("unit") == rq["unit"]
                and (exp_res is None or q.get("resource") == exp_res)
                for q in sess.get("quotas", [])
            )
            if not has_cap_req or not has_sess_req:
                return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
            if "parent" in gp:
                has_parent_req = any(
                    pk[0] == rq["kind"]
                    and pk[2] == rq["unit"]
                    and (exp_res is None or pk[1] == exp_res)
                    for pk in parent_row_caps
                )
                if not has_parent_req:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")

        # L3-19 + L3-20 + L3-42: Unified disclosed-clause & config_sha256 verification (same helper as admit_and_reserve)!
        if "contract_id" in gp:
            assert parsed_contract is not None
            cl_err_bs, _ = self._verify_contract_disclosed_clauses(
                parsed_contract,
                disclosed_clauses,
                leaf_gp=None,
                executor_cfg=executor_cfg,
                inv_action=action,
                inv_arguments=arguments,
                require_runtime_config=True,
            )
            if cl_err_bs is not None:
                return VerifierResult("REFUSE", cl_err_bs)

        def _bucket_for(window: str, anchor_nb: int) -> str:
            if window.startswith("seconds:"):
                sec_s = int(window.split(":", 1)[1])
                return f"sec:{(decision_now // sec_s) * sec_s}"
            if window.startswith("blocks:"):
                blk_n = int(window.split(":", 1)[1])
                k_b = (chain.tip_height - anchor_nb) // blk_n
                return f"blk:{anchor_nb + k_b * blk_n}"
            return "term"

        # D18-H02 / L5-M06: Enforce check_whole_parent_budget_r85 on delegating root (depth 1 OR depth 2 parent) & deduct delegate.pools on direct depth-1 root!
        del_pool_res_bs: dict[tuple[str, str, str, str], int] = {}
        if "parent" not in gp and "delegate" in gp:
            ok_r85_bs, _ = sl.check_whole_parent_budget_r85(gp["delegate"], parent_capabilities=gp["capabilities"])
            if not ok_r85_bs:
                return VerifierResult("REFUSE", "GRANT_CHILD_WIDER")
            for pq_d in gp["delegate"].get("pools", []):
                del_pool_res_bs[(pq_d["kind"], pq_d["resource"], pq_d["unit"], pq_d["window"])] = int(pq_d["max"])
        elif "parent" in gp and parent_gp is not None and "delegate" in parent_gp:
            ok_r85_bs2, _ = sl.check_whole_parent_budget_r85(parent_gp["delegate"], parent_capabilities=parent_gp["capabilities"])
            if not ok_r85_bs2:
                return VerifierResult("REFUSE", "GRANT_CHILD_WIDER")

        # Debit ONLY matched_cap's quotas (and matching session quotas) in deterministic per-quota order: session -> own -> row!
        # L3-49 + D17-B12: Pass 1 checks ALL seconds:* clock watermarks using 4-tuple quota keys BEFORE ceiling checks!
        sess_q_by_key = {
            (sq["kind"], sq["resource"], sq["unit"], sq["window"]): sq
            for sq in sess.get("quotas", [])
        }
        watermark_updates: dict[tuple[str, str, str, str], int] = {}
        for q in matched_cap.get("quotas", []):
            qk_t = (q["kind"], q["resource"], q["unit"], q["window"])
            if q["window"].startswith("seconds:"):
                if decision_now < journal.quota_watermarks.get(qk_t, 0):
                    return VerifierResult("REFUSE", "QUOTA_CLOCK_REGRESSION")
                watermark_updates[qk_t] = decision_now

        debit_lines: list[dict[str, Any]] = []
        planned_delta: dict[tuple[str, tuple[str, str, str, str], str], int] = {}

        for q in matched_cap.get("quotas", []):
            qk_t = (q["kind"], q["resource"], q["unit"], q["window"])
            try:
                amt, _ = compute_quota_debit(action, arguments, q, actual_message_meta=actual_message_meta)
            except ValueError as exc:
                return VerifierResult("REFUSE", str(exc))
            own_ceil = max(0, int(q["max"]) - del_pool_res_bs.get(qk_t, 0))
            targets_for_q: list[tuple[str, str, str, int | None, int, int]] = []
            if qk_t in sess_q_by_key:
                targets_for_q.append(("session", f"session:{sid}", gid, None, int(sess_q_by_key[qk_t]["max"]), gp["not_before_height"]))
            targets_for_q.append(("own", f"own:{gid}", gid, None, own_ceil, gp["not_before_height"]))
            if "parent" in gp and parent_gid is not None and parent_gp is not None and qk_t in parent_row_caps:
                r_ord = int(gp["parent"]["ordinal"])
                targets_for_q.append(("row", f"row:{parent_gid}:{r_ord}", parent_gid, r_ord, parent_row_caps[qk_t], parent_gp["not_before_height"]))

            for acct_kind, scope_id, g_ref, r_ord_opt, ceiling, nb_h in targets_for_q:
                b_id = _bucket_for(q["window"], nb_h)
                bkey = (scope_id, qk_t, b_id)
                used = journal.quotas_used.get(bkey, 0) + planned_delta.get(bkey, 0)
                if ceiling == 0 or used + amt > ceiling:
                    return VerifierResult("REFUSE", "QUOTA_EXCEEDED")
                planned_delta[bkey] = planned_delta.get(bkey, 0) + amt
                dln: dict[str, Any] = {
                    "account": acct_kind,
                    "amount": str(amt),
                    "bucket_id": b_id,
                    "grant_id": g_ref,
                    "quota_kind": q["kind"],
                    "resource": q["resource"],
                    "unit": q["unit"],
                    "window": q["window"],
                }
                if r_ord_opt is not None:
                    dln["row_ordinal"] = r_ord_opt
                debit_lines.append(dln)

        journal_writes: list[dict[str, Any]] = []
        if debit_lines:
            jw_u, j_aerr = _append_journal_checked(
                journal,
                "session-use",
                {
                    "action": action,
                    "debits": debit_lines,
                    "grant_id": gid,
                    "recorded_at": decision_now,
                    "session_id": sid,
                },
            )
            if j_aerr is not None:
                return VerifierResult("REFUSE", j_aerr)
            assert jw_u is not None
            for wk, wv in watermark_updates.items():
                journal.quota_watermarks[wk] = max(journal.quota_watermarks.get(wk, 0), wv)
            journal_writes.append(jw_u)
        return VerifierResult(
            "ADMIT",
            None,
            outcome="executed",
            journal_writes=journal_writes,
            details={"grant_id": gid, "session_id": sid},
        )

    def verify_migration(
        self,
        migration_env: dict[str, Any] | bytes,
        export_bundle: dict[str, Any],
        journal: FencedJournal,
        chain: ChainView | None = None,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        *,
        holder_assent: dict[str, Any] | bytes | None = None,
        dest_accept_stmt: dict[str, Any] | bytes | None = None,
        origin_bundle: dict[str, Any] | None = None,
        origin_bundles_by_oid: dict[str, dict[str, Any]] | None = None,
        mode: str = "activate",
        local_executor_pin: dict[str, Any] | None = None,
    ) -> VerifierResult:
        """Verify exclusive service migration (`stage` vs mandatory-proof `activate`) per SPEC-07 §2 (#4, D17-B02/04/14, L3-25/40..43)."""
        ok_w, res = self._verify_object_wire(migration_env, expected_type="seallink-migration/1")
        if not ok_w:
            return VerifierResult("REFUSE", res)
        migration_env = res
        if mode not in ("stage", "activate"):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        mp = res["payload"]
        if self.binding_profile is None or mp["network"] != self.pinned_network or mp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        if chain is None or not isinstance(export_bundle, dict):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return VerifierResult("REFUSE", cb_err)
        obs_err = self.check_chain_observation(chain, risk_class=1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        manifests = presented_manifests or {}
        dest = mp["dest_executor"]

        # Proof (a1): Local executor pin check runs FIRST so executor mismatches always refuse GRANT_EXECUTOR_MISMATCH!
        if (mode == "activate" and local_executor_pin is None) or (
            local_executor_pin is not None and not _name_pin_equal(local_executor_pin, dest)
        ):
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")

        # Validate export_bundle against closed MigrationExportBundle schema!
        if self.enforce_schemas:
            eb_err = validate_against_schema(
                "schemas/invocation.schema.json#/$defs/MigrationExportBundle",
                export_bundle,
                require_jsonschema=self.require_jsonschema,
            )
            if eb_err is not None:
                return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")

        # Proof (a2): Verify source_executor with unconditional universal origin/ward/end gate + manifest service.receipt_key!
        src = mp["source_executor"]
        has_ob_any = origin_bundle is not None or bool(origin_bundles_by_oid)
        s_nrec, s_nerr = self.resolve_name(
            src["name"],
            chain,
            expected_owner_policy=src["owner_policy"],
            expected_registration=src["registration"],
            allow_unresolved_voluntary_rebind=has_ob_any,
        )
        if s_nerr:
            return VerifierResult("REFUSE", s_nerr)
        assert s_nrec is not None
        rb_err_s = self._verify_rebound_pin(
            s_nrec,
            src,
            origin_bundle,
            chain,
            journal,
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err_s:
            return VerifierResult("REFUSE", rb_err_s)
        s_man, s_merr = self.resolve_manifest(
            src["name"], s_nrec, manifests, chain, journal, record_head=False
        )
        if s_merr:
            return VerifierResult("REFUSE", s_merr)
        assert s_man is not None
        rcpt_key = s_man.get("service", {}).get("receipt_key")
        if not rcpt_key:
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        ok_sig, scode = sl.verify_signature_set(
            sl.signing_digest(mp),
            migration_env["signatures"],
            expected_policy={"m": 1, "pks": [rcpt_key]},
            obj_type="seallink-migration/1",
        )
        if not ok_sig:
            return VerifierResult("REFUSE", scode)
        if mode != "stage":
            mh_err_s = self._commit_manifest_head(src["name"], s_nrec, s_man, chain, journal)
            if mh_err_s:
                return VerifierResult("REFUSE", mh_err_s)

        # Proof (a3): Verify canonical MigrationInventory allowlist + inventory_sha256 + mandatory label (D18-DEC-6, zero execution secrets)
        inv_obj = export_bundle.get("inventory")
        inv_dict = inv_obj if isinstance(inv_obj, dict) else {}
        inv_err = (
            validate_against_schema("schemas/invocation.schema.json#/$defs/MigrationInventory", inv_dict, require_jsonschema=self.require_jsonschema)
            if (self.enforce_schemas and isinstance(inv_obj, dict))
            else None
        )
        try:
            inv_jcs_sha = sl.sha256(sl.jcs_encode(inv_dict)).hex() if isinstance(inv_obj, dict) else ""
        except ValueError:
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        has_forbidden_item = any(
            _is_forbidden_export_item(it)
            for it in inv_dict.get("items", [])
            if isinstance(it, dict)
        )
        inv_ok = (
            isinstance(inv_obj, dict)
            and inv_err is None
            and not has_forbidden_item
            and inv_dict.get("migration_id") == mp["migration_id"]
            and inv_dict.get("holder_name") == mp["holder"]["name"]
            and inv_dict.get("service_type") == mp["service_type"]
            and inv_dict.get("label") == mp["label"]
            and inv_jcs_sha == mp["inventory_sha256"]
        )
        mid = mp["migration_id"]
        if not inv_ok:
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")

        # D18-H03: Validate dest_executor (name + origin/ward gate with forbid_ward=True) STRICTLY BEFORE mode == "stage" return!
        d_nrec, d_nerr = self.resolve_name(
            dest["name"],
            chain,
            expected_owner_policy=dest["owner_policy"],
            expected_registration=dest["registration"],
            allow_unresolved_voluntary_rebind=has_ob_any,
        )
        if d_nerr is not None:
            return VerifierResult("REFUSE", d_nerr)
        assert d_nrec is not None
        rb_err_d = self._verify_rebound_pin(
            d_nrec,
            dest,
            origin_bundle,
            chain,
            None if mode == "stage" else journal,
            origin_bundles_by_oid=origin_bundles_by_oid,
            enforce_origin_if_bound=True,
            forbid_ward=True,
        )
        if rb_err_d:
            return VerifierResult("REFUSE", rb_err_d)

        # Stage mode runs BEFORE source fencing and performs ZERO journal writes!
        if mode == "stage":
            return VerifierResult("ADMIT", None, outcome="reserved", journal_writes=[], details={"mode": "stage", "migration_id": mid})

        # Proof (a4): ACTIVATE mode requires matching journal coordinates, unique migration_id, source-signed migration-fence Statement,
        # AND cryptographic active-chain verification that EVERY declared predecessor_grant_seals[] is confirmed spent!
        if (
            export_bundle.get("source_journal_pos") != mp["journal_pos"]
            or export_bundle.get("source_journal_commitment") != mp["journal_commitment"]
            or mid in journal.migrations_applied
        ):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        f_stmt = export_bundle.get("fencing_statement")
        ok_fs_w, f_stmt_parsed = (
            self._verify_object_wire(f_stmt, expected_type="seallink-statement/1") if f_stmt is not None else (False, None)
        )
        f_res = (
            self.verify_statement(
                f_stmt_parsed,
                chain,
                expected_policy={"m": 1, "pks": [rcpt_key]},
                journal=journal,
                origin_bundle=origin_bundle,
                origin_bundles_by_oid=origin_bundles_by_oid,
            )
            if ok_fs_w
            else None
        )
        fsp = f_stmt_parsed["payload"] if ok_fs_w else {}
        fsubj = fsp.get("subject", {}) if isinstance(fsp, dict) else {}
        if (
            f_res is None
            or f_res.verdict != "ADMIT"
            or fsp.get("statement_kind") != "migration-fence"
            or not _name_pin_equal(fsp.get("issuer"), src)
            or fsubj.get("migration_id") != mid
            or not _name_pin_equal(fsubj.get("holder"), mp["holder"])
            or not _name_pin_equal(fsubj.get("dest_executor"), dest)
            or fsubj.get("source_journal_pos") != mp["journal_pos"]
            or fsubj.get("source_journal_commitment") != mp["journal_commitment"]
            or fsubj.get("inventory_sha256") != mp["inventory_sha256"]
        ):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        for p_seal in fsubj.get("predecessor_grant_seals", []):
            p_spk, _ = sl.compile_script_policy(p_seal["script_policy"])
            p_cre = chain.get_tx(p_seal["txid"])
            p_cre_h = self._tx_confirmed_height(p_cre, chain)
            p_out = chain.get_output(p_seal["txid"], p_seal["vout"])
            p_sp_id = p_out.get("spent_by_txid") if isinstance(p_out, dict) else None
            p_sp_tx = chain.get_tx(p_sp_id) if isinstance(p_sp_id, str) else None
            p_sp_h = self._tx_confirmed_height(p_sp_tx, chain)
            if (
                not p_cre
                or p_cre_h is None
                or not p_out
                or p_out.get("script_pubkey_hex") != p_spk.hex()
                or not self._tx_satisfies_witness_w(p_cre, chain)
                or not p_sp_tx
                or p_sp_h is None
                or (chain.tip_height - p_sp_h + 1) < self.operator_min_depth
                or (p_sp_tx.get("inputs") and not self._tx_spends_outpoint(p_sp_tx, p_seal))
            ):
                return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")

        # Proof (b): Mandatory holder_assent (with ward custody_change quorum when holder is a ward!)
        h_assent = holder_assent if holder_assent is not None else export_bundle.get("holder_assent")
        ok_ha, ha_res = self._verify_object_wire(h_assent, expected_type="seallink-assent/1") if h_assent is not None else (False, None)
        hap = ha_res["payload"] if ok_ha else {}
        if (
            not ok_ha
            or hap.get("target_type") != "seallink-migration/1"
            or hap.get("target_id") != sl.object_id(mp)
            or hap.get("party_name") != mp["holder"]["name"]
            or hap.get("network") != self.pinned_network
            or hap.get("genesis") != self.pinned_genesis
            or chain.now < hap["issued_at"]
            or chain.now >= hap["expires_at"]
        ):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        h_nrec, h_nerr = self.resolve_name(
            mp["holder"]["name"],
            chain,
            expected_owner_policy=mp["holder"]["owner_policy"],
            expected_registration=mp["holder"]["registration"],
            allow_unresolved_voluntary_rebind=has_ob_any,
        )
        if h_nerr:
            return VerifierResult("REFUSE", h_nerr)
        assert h_nrec is not None
        wstate_h: dict[str, Any] | None = None
        # D17-B02: History + presented origin_bundle only (no registered_bindings)
        hist_oid_h = h_nrec.get("_historical_origin_id")
        ob_h = (
            self._pick_origin_bundle_for_oid(hist_oid_h, origin_bundle, origin_bundles_by_oid)
            if hist_oid_h
            else origin_bundle
        )
        src_or_dest_claimed_ob = False
        if origin_bundle is not None and not hist_oid_h:
            if s_nrec.get("_historical_origin_id") or s_nrec.get("_voluntary_rebinds"):
                src_or_dest_claimed_ob = True
            else:
                d_nrec_peek = chain.get_name_for_registration(dest["name"], dest["registration"], historical=True)
                if isinstance(d_nrec_peek, dict):
                    for u_dp in d_nrec_peek.get("updates", []):
                        val_dp, _ = self._parse_update_value(u_dp, dest["name"])
                        if isinstance(val_dp, dict) and isinstance(val_dp.get("link"), dict) and "origin" in val_dp["link"]:
                            src_or_dest_claimed_ob = True
                            break
        if hist_oid_h or (ob_h is not None and not src_or_dest_claimed_ob):
            wstate_h, woerr = self.verify_origin_and_status(ob_h, chain, journal=journal)
            if woerr:
                return VerifierResult("REFUSE", woerr)
            assert wstate_h is not None
            if (hist_oid_h and wstate_h["origin_id"] != hist_oid_h) or not _name_pin_equal(
                wstate_h.get("effective_binding", wstate_h["binding"]), mp["holder"]
            ):
                return VerifierResult("REFUSE", "ORIGIN_BINDING_INVALID")
            if wstate_h["capacity"] == "ward":
                ok_wg, wgerr, _ = self.verify_ward_approvals(
                    ha_res, wstate_h, chain, journal=journal, origin_bundles_by_oid=origin_bundles_by_oid
                )
                if not ok_wg:
                    return VerifierResult("REFUSE", wgerr)
        elif h_nrec.get("_voluntary_rebinds"):
            rb_err_h = self._verify_rebound_pin(
                h_nrec, mp["holder"], origin_bundle, chain, journal, origin_bundles_by_oid=origin_bundles_by_oid
            )
            if rb_err_h:
                return VerifierResult("REFUSE", rb_err_h)
        if wstate_h is None or wstate_h["capacity"] != "ward":
            hpol, hrerr = self.resolve_role_policy(h_nrec, "grant", ha_res.get("signatures", {}).get("policy"))
            ok_hs = (
                hrerr is None
                and hpol is not None
                and not self._is_policy_compromised_at(h_nrec, mp["holder"], "grant", hpol, chain.tip_height, chain)
                and sl.verify_signature_set(sl.signing_digest(hap), ha_res.get("signatures", {}), expected_policy=hpol, obj_type="seallink-assent/1")[0]
            )
            if not ok_hs:
                return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")

        # Proof (c) [D18-DEC-6]: Mandatory confirmed holder manifest pinning exact triple (service_type, label, provider == dest_executor)!
        h_man, h_merr = self.resolve_manifest(mp["holder"]["name"], h_nrec, manifests, chain, journal)
        if h_merr and h_merr != "MANIFEST_UNAVAILABLE":
            return VerifierResult("REFUSE", h_merr)
        if h_man is None or not any(
            p.get("service_type") == mp["service_type"]
            and p.get("label") == mp["label"]
            and _name_pin_equal(p.get("provider"), dest)
            for p in h_man.get("providers", [])
        ):
            return VerifierResult("REFUSE", "SERVICE_PROVIDER_UNBOUND")

        # Proof (d) [#4, L3-25, L5-M12, D17-B04, D18-B09]: Mandatory dest_executor service.receipt_key; commit manifest-head AFTER dest_accept_stmt auth!
        d_stmt = dest_accept_stmt if dest_accept_stmt is not None else export_bundle.get("dest_accept_stmt")
        ok_ds_w, d_stmt_parsed = (
            self._verify_object_wire(d_stmt, expected_type="seallink-statement/1")
            if d_stmt is not None
            else (False, None)
        )
        if not ok_ds_w:
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        d_man, d_merr = self.resolve_manifest(dest["name"], d_nrec, manifests, chain, journal, record_head=False)
        if d_merr is not None or d_man is None:
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        d_rkey = d_man.get("service", {}).get("receipt_key")
        s_res = (
            self.verify_statement(
                d_stmt_parsed,
                chain,
                expected_policy={"m": 1, "pks": [d_rkey]},
                journal=journal,
                origin_bundle=origin_bundle,
                origin_bundles_by_oid=origin_bundles_by_oid,
            )
            if isinstance(d_rkey, str)
            else VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        )
        dsp = d_stmt_parsed["payload"]
        dsubj = dsp.get("subject", {}) if isinstance(dsp, dict) else {}
        if (
            s_res.verdict != "ADMIT"
            or dsp.get("statement_kind") != "migration-accept"
            or not _name_pin_equal(dsp.get("issuer"), dest)
            or dsubj.get("migration_id") != mp["migration_id"]
            or dsubj.get("inventory_sha256") != mp["inventory_sha256"]
            or not _name_pin_equal(dsubj.get("holder"), mp["holder"])
            or not _name_pin_equal(dsubj.get("source_executor"), src)
        ):
            return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")
        mh_err_d = self._commit_manifest_head(dest["name"], d_nrec, d_man, chain, journal)
        if mh_err_d:
            return VerifierResult("REFUSE", mh_err_d)

        jw_m, j_aerr = _append_journal_checked(
            journal,
            "migration-applied",
            {
                "holder_name": mp["holder"]["name"],
                "inventory_sha256": mp["inventory_sha256"],
                "migration_id": mid,
                "recorded_at": chain.now,
                "source_name": src["name"],
            },
        )
        if j_aerr is not None:
            return VerifierResult("REFUSE", j_aerr)
        assert jw_m is not None
        return VerifierResult("ADMIT", None, outcome="executed", journal_writes=[jw_m])

    def verify_federation_disclosure(
        self,
        policy: dict[str, Any],
        peer_ctx: dict[str, Any],
        grant_env: dict[str, Any] | bytes,
        chain: ChainView | None = None,
        *,
        presented_manifests: dict[str, dict[str, Any]] | None = None,
        journal: FencedJournal | None = None,
    ) -> VerifierResult:
        """Verify two-phase federated screening and L2-gated Contour A direct PII disclosure (SPEC-07 §3, D17-H20, L5-M11, L3-24/39/42/43, B1-21)."""
        if "federated-screening" not in self.enabled_modules:
            return VerifierResult("REFUSE", "ACTION_UNSUPPORTED")
        if not isinstance(policy, dict) or not isinstance(peer_ctx, dict):
            return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
        ok_g, g_res = self._verify_object_wire(grant_env, expected_type="seallink-grant/1")
        if not ok_g:
            return VerifierResult("REFUSE", g_res)
        gp = g_res["payload"]
        if self.binding_profile is None or gp["network"] != self.pinned_network or gp["genesis"] != self.pinned_genesis:
            return VerifierResult("REFUSE", "CHAIN_MISMATCH")
        # Fail closed if chain or journal is omitted!
        if chain is None or journal is None:
            return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
        cb_err = self._check_chain_binding(chain)
        if cb_err:
            return VerifierResult("REFUSE", cb_err)
        j_err = self._check_journal(journal)
        if j_err:
            return VerifierResult("REFUSE", j_err)
        gid = sl.object_id(gp)
        if journal.lookup_closure({"subject_id": gid, "subject_kind": "grant"}, legacy_key=gid) is not None:
            return VerifierResult("REFUSE", "GRANT_CLOSED")

        phase = peer_ctx.get("phase")
        if phase not in ("screening", "pii_disclosure"):
            return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
        obs_err = self.check_chain_observation(chain, risk_class=2 if phase == "screening" else 1)
        if obs_err:
            return VerifierResult("REFUSE", obs_err)
        decision_now = self._decision_now(chain)
        # Mandatory grant height window, revocable UTXO seal (forbidding single_use), concrete executor (forbidding executor_ref)!
        if not (gp["not_before_height"] <= chain.tip_height < gp["not_after_height"]) or (
            "not_after_unix" in gp and decision_now >= gp["not_after_unix"]
        ):
            return VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED")
        if (
            gp["revocation"]["mode"] != "seal"
            or gp["revocation"]["kind"] != "revocable"
            or not isinstance(gp.get("issuer"), dict)
            or not isinstance(gp.get("executor"), dict)
        ):
            return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
        # L3-39: Enforce BOTH policy.local_executor AND policy.local_executor_name across BOTH phases!
        if isinstance(policy.get("local_executor"), dict):
            le = policy["local_executor"]
            if gp["executor"]["name"] != le.get("name") or gp["executor"]["key"] != le.get("key"):
                return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")
        if isinstance(policy.get("local_executor_name"), str) and gp["executor"]["name"] != policy["local_executor_name"]:
            return VerifierResult("REFUSE", "GRANT_EXECUTOR_MISMATCH")

        fed_seal_op = {"txid": gp["revocation"]["seal"]["txid"], "vout": gp["revocation"]["seal"]["vout"]}
        if journal.lookup_closure({"outpoint": fed_seal_op, "subject_kind": "seal"}, legacy_key=_outpoint_key(fed_seal_op)) is not None:
            return VerifierResult("REFUSE", "SEAL_SPENT")
        fed_req_depth = max(gp.get("min_depth", 1), self.operator_min_depth)
        _, serr, _ = self.evaluate_seal(
            gp["revocation"]["seal"], chain, required_depth=fed_req_depth, journal=journal, subject_id=gid, subject_kind="grant"
        )
        if serr:
            return VerifierResult("REFUSE", serr)

        # Authenticate root issuer identity, active-chain recent_block, durable role closures, link.grant continuity, 0x0b cutoff, & origin/ward status!
        iss_pin = gp["issuer"]
        h_nrec, h_nerr = self.resolve_name(
            iss_pin["name"],
            chain,
            expected_owner_policy=iss_pin["owner_policy"],
            expected_registration=iss_pin["registration"],
            allow_unresolved_voluntary_rebind=(peer_ctx.get("origin_bundle") is not None or bool(peer_ctx.get("origin_bundles_by_oid"))),
        )
        if h_nerr:
            return VerifierResult("REFUSE", h_nerr)
        assert h_nrec is not None
        # D17-B02 / D18-M14: History + presented origin_bundle matching iss_pin only (never confuse recipient origin_bundle with issuer!)
        hist_oid_f = h_nrec.get("_historical_origin_id")
        ob_iss_f: dict[str, Any] | None = None
        if hist_oid_f:
            ob_iss_f = self._pick_origin_bundle_for_oid(hist_oid_f, peer_ctx.get("origin_bundle"), peer_ctx.get("origin_bundles_by_oid"))
        else:
            cand_ob_f = peer_ctx.get("origin_bundle")
            if cand_ob_f is not None:
                ob_iss_f = cand_ob_f
            elif isinstance(peer_ctx.get("origin_bundles_by_oid"), dict):
                for cob in peer_ctx["origin_bundles_by_oid"].values():
                    if self._origin_bundle_references_reg(cob, iss_pin["registration"]):
                        ob_iss_f = cob
                        break
        wstate_f: dict[str, Any] | None = None
        if hist_oid_f or ob_iss_f is not None:
            wstate_f, woerr_f = self.verify_origin_and_status(ob_iss_f, chain, journal=journal)
            if woerr_f:
                return VerifierResult("REFUSE", woerr_f)
            assert wstate_f is not None
            if (hist_oid_f is not None and wstate_f["origin_id"] != hist_oid_f) or not _name_pin_equal(wstate_f.get("effective_binding", wstate_f["binding"]), iss_pin):
                return VerifierResult("REFUSE", "ORIGIN_BINDING_INVALID")
            if wstate_f["capacity"] == "ward":
                if phase == "pii_disclosure":
                    return VerifierResult("REFUSE", "WARD_AUTONOMOUS_FORBIDDEN")
                ok_wf, werr_f, _ = self.verify_ward_approvals(
                    g_res, wstate_f, chain, journal=journal, origin_bundles_by_oid=peer_ctx.get("origin_bundles_by_oid")
                )
                if not ok_wf:
                    return VerifierResult("REFUSE", werr_f)
        elif h_nrec.get("_voluntary_rebinds"):
            return VerifierResult("REFUSE", "ORIGIN_STATUS_INCOMPLETE")
        f_recent_h = chain.raw.get("blocks", {}).get(gp["recent_block"])
        if f_recent_h is None:
            return VerifierResult("REFUSE", "CHAIN_RECENCY_INVALID")
        if gp["not_before_height"] < f_recent_h:
            return VerifierResult("REFUSE", "GRANT_WINDOW_CLOSED")
        if wstate_f is None or wstate_f["capacity"] != "ward":
            fed_pres_rpol = iss_pin.get("role_policy") or (
                g_res.get("signatures", {}).get("policy") if isinstance(g_res.get("signatures"), dict) else None
            )
            if isinstance(fed_pres_rpol, dict):
                fed_rsubj = {
                    "name": iss_pin["name"],
                    "policy_sha256": _policy_sha256(fed_pres_rpol),
                    "registration": iss_pin["registration"],
                    "role": "grant",
                    "subject_kind": "role",
                }
                fed_rcl_comp = journal.lookup_closure(fed_rsubj, cause="CRED_ISSUER_CLOSED")
                if fed_rcl_comp is not None:
                    ex_fhc = fed_rcl_comp.get("subject", {}).get("cutoff_height")
                    if ex_fhc is None or chain.tip_height >= int(ex_fhc):
                        return VerifierResult("REFUSE", "CRED_ISSUER_CLOSED")
                fed_rcl_rot = journal.lookup_closure(fed_rsubj, cause="NAME_ROLE_CHANGED")
                if fed_rcl_rot is not None:
                    ex_frbh = fed_rcl_rot.get("subject", {}).get("retired_before_height")
                    if ex_frbh is None or int(f_recent_h) < int(ex_frbh):
                        return VerifierResult("REFUSE", "NAME_ROLE_CHANGED")
                min_hc_f_pre = self._policy_compromised_cutoff(h_nrec, iss_pin, "grant", fed_pres_rpol, chain)
                if min_hc_f_pre is not None:
                    return VerifierResult("REFUSE", "CRED_ISSUER_CLOSED")
            rpol_f, rerr_f = self.resolve_role_policy(h_nrec, "grant", iss_pin.get("role_policy"), recent_block_height=f_recent_h)
            if rerr_f:
                return VerifierResult("REFUSE", rerr_f)
            assert rpol_f is not None
            ok_gs, gscode = sl.verify_signature_set(
                sl.signing_digest(gp), g_res.get("signatures", {}), expected_policy=rpol_f, obj_type="seallink-grant/1"
            )
            if not ok_gs:
                return VerifierResult("REFUSE", gscode)

        # Require on-chain 0x01/0x02 issuance anchor proof with exact refusal code propagation (B1-21, L3-42)!
        if not isinstance(peer_ctx.get("issuance_txid"), str):
            return VerifierResult("REFUSE", "CHAIN_FRAME_INVALID")
        fed_pe: dict[str, Any] = {"grant_id": gid, "issuance_txid": peer_ctx["issuance_txid"]}
        if isinstance(peer_ctx.get("batch_proof"), dict):
            fed_pe["batch_proof"] = peer_ctx["batch_proof"]
        anc_err_f = self._verify_issuance_anchor_live(g_res, fed_pe, chain, recent_height=int(f_recent_h), allow_batch=True, nrec=h_nrec)
        if anc_err_f is not None:
            return VerifierResult("REFUSE", anc_err_f)

        # D17-H20 / L3-10: Full SPEC-06 §4 Step 8 contract & framework verification across BOTH federation phases with exact refusal code propagation!
        if "contract_id" in gp:
            ok_cf, err_cf, _ = self._verify_contract_and_framework(
                contract_id=gp["contract_id"],
                leaf_gp=gp,
                iss_pin=iss_pin,
                rcpt_spec=gp["recipient"],
                wstate=wstate_f,
                ppath=[fed_pe],
                bundle=peer_ctx,
                chain=chain,
                journal=journal,
                executor_cfg=policy.get("executor_cfg") if isinstance(policy.get("executor_cfg"), dict) else policy,
                origin_bundle=peer_ctx.get("origin_bundle"),
                origin_bundles_by_oid=peer_ctx.get("origin_bundles_by_oid"),
                require_runtime_config=isinstance(policy.get("runtime_config_sha256"), str) or isinstance(policy.get("executor_cfg"), dict),
                decision_now=decision_now,
            )
            if not ok_cf:
                assert err_cf is not None
                return err_cf

        # L5-M11: Whenever grant.recipient.mode == "name", resolve full recipient NamePin + universal origin/ward/end gate in BOTH phases!
        rcpt_f = gp["recipient"]
        if rcpt_f.get("mode") == "name":
            r_ob_f = peer_ctx.get("recipient_origin_bundle") or peer_ctx.get("origin_bundle")
            r_obs_f = peer_ctx.get("origin_bundles_by_oid")
            r_nrec_f, r_nerr_f = self.resolve_name(
                rcpt_f["name"],
                chain,
                expected_owner_policy=rcpt_f["owner_policy"],
                expected_registration=rcpt_f["registration"],
                allow_unresolved_voluntary_rebind=(r_ob_f is not None or bool(r_obs_f)),
            )
            if r_nerr_f:
                return VerifierResult("REFUSE", r_nerr_f)
            assert r_nrec_f is not None
            rb_err_rf = self._verify_rebound_pin(
                r_nrec_f,
                rcpt_f,
                r_ob_f,
                chain,
                journal,
                origin_bundles_by_oid=r_obs_f,
                enforce_origin_if_bound=True,
                forbid_ward=True,
            )
            if rb_err_rf:
                return VerifierResult("REFUSE", rb_err_rf)

        if phase == "screening":
            peer_id = peer_ctx.get("peer_id")
            if not isinstance(peer_id, str) or peer_id not in set(policy.get("trusted_peers", [])):
                return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
            # L3-24: Peer identity binding for ALL recipient modes (name OR trusted_peer_keys for key/group)!
            if rcpt_f.get("mode") == "name":
                rcpt_ok = peer_id == rcpt_f.get("name")
            else:
                tp_keys = policy.get("trusted_peer_keys")
                rcpt_ok = (
                    isinstance(tp_keys, dict)
                    and isinstance(tp_keys.get(peer_id), dict)
                    and _normalize_policy(_recipient_expected_policy(rcpt_f)[0]) == _normalize_policy(tp_keys[peer_id])
                )
            # L3-24: Data & Tool Boundary — non-empty capabilities, ALL have quotas, ALL have external_mutation == False!
            scr_caps = gp.get("capabilities", [])
            caps_ok = (
                bool(scr_caps)
                and all(bool(c.get("quotas")) for c in scr_caps)
                and all(ACTION_PROFILES.get(c["action"], {}).get("external_mutation") is False for c in scr_caps)
            )
            if rcpt_ok and caps_ok:
                return VerifierResult("ADMIT", None, outcome="executed")
        else:
            # Strict single direct hop TO exact recipient_name (L3-43: guard unhashable/non-str role and non-dict manifests!)
            hops = peer_ctx.get("route_hops", [])
            approval_cmd = peer_ctx.get("approval_command")
            dev_proof = peer_ctx.get("device_proof")
            forbidden_roles = {"screening_agent", "hub", "relay"}
            if (
                rcpt_f.get("mode") != "name"
                or not isinstance(hops, list)
                or len(hops) != 1
                or not isinstance(hops[0], dict)
                or not isinstance(hops[0].get("role"), str)
                or hops[0]["role"] in forbidden_roles
                or hops[0].get("actor") != rcpt_f["name"]
                or approval_cmd is None
                or not isinstance(peer_ctx.get("fields_sha256"), str)
            ):
                return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
            manifests_raw = presented_manifests if presented_manifests is not None else peer_ctx.get("manifests")
            if manifests_raw is not None and not isinstance(manifests_raw, dict):
                return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")
            manifests = manifests_raw or {}
            # D18-B09: Pre-auth manifest resolution uses record_head=False; verify_owner_command commits manifest-head after device auth!
            o_man, o_merr = self.resolve_manifest(iss_pin["name"], h_nrec, manifests, chain, journal, record_head=False)
            if o_merr:
                return VerifierResult("REFUSE", o_merr)
            assert o_man is not None
            ok_ac, ac_parsed = self._verify_object_wire(approval_cmd, expected_type="seallink-owner-command/1")
            if not ok_ac:
                return VerifierResult("REFUSE", ac_parsed)
            # L3-27 + L3-39: Pass mandatory trust_root_pin=iss_pin and expected_target_executor=gp["executor"]["name"]!
            cmd_res = self.verify_owner_command(
                ac_parsed,
                dev_proof,
                is_foreign_service=False,
                chain=chain,
                trust_root_pin=iss_pin,
                owner_manifest=o_man,
                journal=journal,
                origin_bundle=peer_ctx.get("origin_bundle"),
                origin_bundles_by_oid=peer_ctx.get("origin_bundles_by_oid"),
                expected_target_executor=gp["executor"]["name"],
                expected_rp_id=policy.get("expected_rp_id"),
                record_nonce=False,
            )
            if cmd_res.verdict != "ADMIT":
                return cmd_res
            cp = ac_parsed["payload"]
            cargs = cp.get("arguments", {})
            cmd_ok = (
                cp.get("level") == 2
                and cp.get("command") == "approve-pii-disclosure"
                and cargs.get("grant_id") == gid
                and cargs.get("route_mode") == "direct"
                and cargs.get("recipient_name") == rcpt_f["name"]
                and cargs.get("fields_sha256") == peer_ctx["fields_sha256"]
            )
            if cmd_ok:
                jw_n, j_aerr = _append_journal_checked(
                    journal,
                    "nonce",
                    {
                        "expires_at": cp["exp"],
                        "invocation_id": sl.object_id(cp),
                        "nonce": cp["nonce"],
                        "scope": "owner-command",
                    },
                )
                if j_aerr is not None:
                    return VerifierResult("REFUSE", j_aerr)
                assert jw_n is not None
                return VerifierResult(
                    "ADMIT",
                    None,
                    outcome="executed",
                    journal_writes=[jw_n],
                    details={"grant_id": gid, "route_mode": "direct"},
                )
        return VerifierResult("REFUSE", "FEDERATION_POLICY_DENIED")


def self_test() -> None:
    """Comprehensive Wave 2 unit & regression suite covering all draft.18 verifier fixes & Python-internal journal invariants."""
    genesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    rt_genesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"

    def _kp(seed: str) -> dict[str, Any]:
        sk = sl.deterministic_privkey(f"d18-w2:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def _h32(label: str) -> str:
        return sl.sha256(f"d18-w2-h:{label}".encode("utf-8")).hex()

    def _bh(h: int) -> str:
        return _h32(f"blk-{h}")

    def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
        blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
        btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
        # Default confirmed funding tx at tip_h - 2500
        fund_k = _kp("default-funder")
        fund_txid = _h32("default-fund-tx")
        return {
            "network": "main",
            "genesis": genesis,
            "tip_height": tip_h,
            "tip_hash": _bh(tip_h),
            "tip_header_time": now - 60,
            "tip_first_sight": now - 30,
            "now": now,
            "clock_watermark": now - 100,
            "tip_median_time_past": now - 300,
            "credible_utc_interval": [now - 10, now + 10],
            "best_header_height": tip_h,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "observation_bracket": {
                "consistent": True,
                "start": {"height": tip_h, "hash": _bh(tip_h)},
                "end": {"height": tip_h, "hash": _bh(tip_h)},
            },
            "comparison_peers": [
                {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
                {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            ],
            "blocks": blks,
            "block_times": btimes,
            "names": {},
            "txs": {
                fund_txid: {
                    "block_hash": _bh(tip_h - 2500),
                    "block_time": btimes[str(tip_h - 2500)],
                    "confirmed_height": tip_h - 2500,
                    "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
                }
            },
            "_fund_txid": fund_txid,
            "_fund_k": fund_k,
        }

    def _w_input(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, *, key_info: dict[str, Any] | None = None, sighash: int = 0x01) -> dict[str, Any]:
        ptx = prev_txid or ch["_fund_txid"]
        ki = key_info or ch["_fund_k"]
        return make_segwit_input(ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def _add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None, version: int | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opreturn_hex is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
        tx: dict[str, Any] = {
            "block_hash": _bh(h),
            "block_time": ch["block_times"][str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [_w_input(ch)],
            "outputs": outs,
        }
        if version is not None:
            tx["version"] = version
        ch["txs"][txid] = tx

    def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int = 748000, upd_h: int = 749000, extra_updates: list[dict[str, Any]] | None = None, first_only: bool = False, firstupdate_self_funded: bool | None = None) -> dict[str, Any]:
        rec = make_name_history(
            name, reg, owner_pol, val_obj,
            first_height=first_h, update_height=upd_h, extra_updates=extra_updates,
            first_only=first_only, firstupdate_self_funded=firstupdate_self_funded,
        )
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = _bh(uh)
                u["block_time"] = ch["block_times"][str(uh)]
        ch["names"][name] = rec
        return rec

    def _clean_ch(ch: dict[str, Any]) -> ChainView:
        d = {k: v for k, v in ch.items() if not k.startswith("_")}
        return ChainView(d)

    # 1. D18-H09 + D18-M07 + D18-DEC-1: FencedJournal write-ahead staging, CAS abort, replay_persisted_entries, closure preservation, 4-elem watermarks, chain_scope
    jid = _h32("j-w2")
    ew_shared: dict[str, Any] = {}
    j_ok = FencedJournal(jid, external_witness=ew_shared, write_token=1, chain_scope=("main", genesis))
    assert j_ok.commitment == sl.journal_commit_init(jid, "main", genesis)
    j_ok.append("nonce", {"expires_at": 1770000500, "invocation_id": _h32("inv1"), "nonce": "a" * 64, "scope": "auth"})
    saved_pos, saved_com = j_ok.pos, j_ok.commitment

    # CAS abort must NOT mutate local entries/pos/commitment/witness_pos!
    j_ok.write_token = 999
    try:
        j_ok.append("nonce", {"expires_at": 1770000600, "invocation_id": _h32("inv2"), "nonce": "b" * 64, "scope": "auth"})
        raise AssertionError("stale CAS should fail")
    except PermissionError:
        pass
    assert j_ok.pos == saved_pos and j_ok.commitment == saved_com and len(j_ok.entries) == 1 and j_ok._staged_entry is None
    j_ok.write_token = 1
    j_ok.write_token_active = True

    # Closure cause preservation on non-role subjects
    subj_g = {"subject_id": _h32("g1"), "subject_kind": "grant"}
    j_ok.record_closure(subj_g, "SEAL_SPENT", observed_at=1770000000, observed_height=750000)
    j_ok.record_closure(subj_g, "GRANT_CLOSED", observed_at=1770000001, observed_height=750001)
    assert j_ok.lookup_closure(subj_g)["cause"] == "SEAL_SPENT"

    # replay_persisted_entries verifies token_sha256 without overwriting session_token_map
    tok_real = "1" * 64
    tok_fake = "2" * 64
    tok_real_h = sl.sha256(tok_real.encode("utf-8")).hex()
    tok_fake_h = sl.sha256(tok_fake.encode("utf-8")).hex()
    sid_1 = _h32("sess1")
    j_ok.append("session-state", {
        "expires_at": 1770003600,
        "grant_id": _h32("g-s1"),
        "nonce": "c" * 64,
        "op": "open",
        "recorded_at": 1770000000,
        "session_id": sid_1,
        "slot_binding": "slot-1",
        "token_sha256": tok_real_h,
    })
    j_re_ok = FencedJournal.replay_persisted_entries(
        jid, j_ok.entries, external_witness=copy.deepcopy(ew_shared), session_token_map={sid_1: tok_real_h}
    )
    assert j_re_ok.check_continuity() is None
    j_re_bad = FencedJournal.replay_persisted_entries(
        jid, j_ok.entries, external_witness=copy.deepcopy(ew_shared), session_token_map={sid_1: tok_fake_h}
    )
    assert j_re_bad.check_continuity() == "JOURNAL_LOST"
    assert j_ok.bind_chain("regtest", rt_genesis) == "CHAIN_MISMATCH"
    j_from_d = FencedJournal.from_dict({
        "chain_scope": ["main", genesis],
        "journal_id": _h32("j-fd"),
        "quota_watermarks": [{"qkey": ["count", "mailbox:id/alice:inbox", "calls", "seconds:60"], "watermark": 1770000000}],
    })
    assert j_from_d.quota_watermarks[("count", "mailbox:id/alice:inbox", "calls", "seconds:60")] == 1770000000

    # 2. D18-M10: ChainView.apply_patch recursive RFC 7396
    cv = ChainView({"a": {"x": 1, "y": 2}, "b": 3})
    cv.apply_patch({"a": {"y": None, "z": 4}, "b": {"nested": True}})
    assert cv.raw == {"a": {"x": 1, "z": 4}, "b": {"nested": True}}

    # 3. D18-H07: Wire Step 9b.2 SSRF checks on card.relays[], manifest.service.endpoint, mirror_endpoints[]
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES)
    bad_card = {
        "contact": "alice@example.com",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": ["wss://127.0.0.1/relay"],
        "replaces": 0,
        "role": "tester",
        "seq": 1,
        "transports": [],
        "type": "seallink-card/1",
    }
    ok_c, code_c = v._verify_object_wire(bad_card, expected_type="seallink-card/1")
    assert (ok_c, code_c) == (False, "WIRE_STRING"), (ok_c, code_c)
    bad_man = {
        "network": "main",
        "owner": "id/svc",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://169.254.169.254/seallink",
            "receipt_key": _kp("svc-r")["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": _h32("tls"),
        },
        "type": "seallink-manifest/1",
    }
    ok_m, code_m = v._verify_object_wire(bad_man, expected_type="seallink-manifest/1")
    assert (ok_m, code_m) == (False, "WIRE_STRING"), (ok_m, code_m)
    bad_man_mirror = {
        "cred": {"mirror_endpoints": [{"url": "https://[::ffff:127.0.0.1]/m"}]},
        "network": "main",
        "owner": "id/iss",
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    ok_mm, code_mm = v._verify_object_wire(bad_man_mirror, expected_type="seallink-manifest/1")
    assert (ok_mm, code_mm) == (False, "WIRE_STRING"), (ok_mm, code_mm)

    # 4. D18-M05: _statement_subject_scope_key includes override_id on root-cancel & endpoint on transport-binding
    k_rc1 = _statement_subject_scope_key({"statement_kind": "root-cancel", "subject": {"host_id": "h1", "override_id": "ov1"}})
    k_rc2 = _statement_subject_scope_key({"statement_kind": "root-cancel", "subject": {"host_id": "h1", "override_id": "ov2"}})
    assert k_rc1 != k_rc2
    k_tb1 = _statement_subject_scope_key({"statement_kind": "transport-binding", "subject": {"transport": "https", "endpoint": "https://a.example"}})
    k_tb2 = _statement_subject_scope_key({"statement_kind": "transport-binding", "subject": {"transport": "https", "endpoint": "https://b.example"}})
    assert k_tb1 != k_tb2

    # 5. D18-DEC-4: Strict Witness Profile W non-allowlisted item "02" rejected; missing funding prevout rejected
    ch_w = _make_chain()
    k_w = _kp("w-test")
    k_w2 = _kp("w-test-2")
    pol_2of2 = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(k_w["pk33"], k_w2["pk33"])}
    spk_2of2, ws_2of2 = sl.compile_script_policy(pol_2of2)
    assert ws_2of2 is not None
    prev_2of2_tx = _h32("prev-2of2")
    _add_tx(ch_w, prev_2of2_tx, 749900, {"0": {"script_pubkey_hex": spk_2of2.hex(), "value_sat": 1000}})
    sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
    tx_bad_wit = {"inputs": [{"prev_txid": prev_2of2_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["02", sig_hex, sig_hex, ws_2of2.hex()]}]}
    tx_good_wit = {"inputs": [{"prev_txid": prev_2of2_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, ws_2of2.hex()]}]}
    assert v._tx_satisfies_witness_w(tx_bad_wit, _clean_ch(ch_w)) is False
    assert v._tx_satisfies_witness_w(tx_good_wit, _clean_ch(ch_w)) is True

    # 6. D18-M08 + D18-H06: resolve_name rejects block_hash/confirmed_height mismatch & auth_s == "unavailable"
    ch_n = _make_chain()
    kn = _kp("name-owner")
    kr = _kp("name-role")
    nreg = {"txid": _h32("n-fu"), "vout": 0}
    _add_name(ch_n, "id/alice", nreg, kn["owner_pol"], {"link": {"grant": kr["xonly"]}})
    assert v.resolve_name("id/alice", _clean_ch(ch_n))[1] is None
    ch_n_bad_bh = copy.deepcopy(ch_n)
    ch_n_bad_bh["names"]["id/alice"]["updates"][1]["block_hash"] = _bh(749001)  # mismatches confirmed_height 749000!
    assert v.resolve_name("id/alice", _clean_ch(ch_n_bad_bh))[1] == "NAME_HISTORY_UNAVAILABLE"
    ch_n_unav = copy.deepcopy(ch_n)
    ch_n_unav["names"]["id/alice"]["updates"][1]["prev_input"]["witness_policy"] = {"kind": "unknown_unspent_spk", "spk_hex": "0014" + "11" * 20}
    assert v.resolve_name("id/alice", _clean_ch(ch_n_unav), require_writer=False)[1] == "NAME_HISTORY_UNAVAILABLE"

    # 7. D18-B09: Monotonic removed_sets (reintroduction + reorg rollback) & pre-auth manifest-head isolation
    ch_m = _make_chain()
    km_o = _kp("man-owner")
    km_bad = _kp("man-bad")
    mreg = {"txid": _h32("man-fu"), "vout": 0}
    auth_head = {"merkle_root": _h32("aroot"), "network": "main", "owner": "id/bob", "seq": 1, "set_kind": "auth", "type": "seallink-set-head/1"}
    auth_head_s2 = {**auth_head, "seq": 2}
    man_s1 = {"network": "main", "owner": "id/bob", "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(auth_head)}}, "type": "seallink-manifest/1"}
    man_s2 = {"network": "main", "owner": "id/bob", "seq": 2, "type": "seallink-manifest/1"}  # removes auth set (rem_seq = 1)
    man_s3 = {"network": "main", "owner": "id/bob", "seq": 3, "sets": {"auth": {"seq": 2, "sha256": sl.content_addr(auth_head_s2)}}, "type": "seallink-manifest/1"}  # reintroduces auth at seq 2 > 1
    _add_name(ch_m, "id/bob", mreg, km_o["owner_pol"], {"m": {"h": sl.content_addr(man_s1), "s": 1}}, upd_h=749000)
    jm = FencedJournal(_h32("j-man"), chain_scope=("main", genesis))
    nrec1, _ = v.resolve_name("id/bob", _clean_ch(ch_m))
    assert v.resolve_manifest("id/bob", nrec1, {"id/bob": man_s1}, _clean_ch(ch_m), jm)[1] is None
    _add_name(ch_m, "id/bob", mreg, km_o["owner_pol"], {"m": {"h": sl.content_addr(man_s2), "s": 2}}, upd_h=749010)
    nrec2, _ = v.resolve_name("id/bob", _clean_ch(ch_m))
    assert v.resolve_manifest("id/bob", nrec2, {"id/bob": man_s2}, _clean_ch(ch_m), jm)[1] is None
    _add_name(ch_m, "id/bob", mreg, km_o["owner_pol"], {"m": {"h": sl.content_addr(man_s3), "s": 3}}, upd_h=749020)
    nrec3, _ = v.resolve_name("id/bob", _clean_ch(ch_m))
    assert v.resolve_manifest("id/bob", nrec3, {"id/bob": man_s3}, _clean_ch(ch_m), jm)[1] is None
    # Now simulate chain reorg back to man_s1 (auth.seq = 1 <= removed watermark 1) -> MUST refuse MANIFEST_ROLLBACK!
    _add_name(ch_m, "id/bob", mreg, km_o["owner_pol"], {"m": {"h": sl.content_addr(man_s1), "s": 1}}, upd_h=749000)
    nrec_reorg, _ = v.resolve_name("id/bob", _clean_ch(ch_m))
    assert v.resolve_manifest("id/bob", nrec_reorg, {"id/bob": man_s1}, _clean_ch(ch_m), jm)[1] == "MANIFEST_ROLLBACK"

    # Pre-auth manifest-head isolation in verify_auth_challenge: wrong key MUST NOT write manifest-head!
    jm_pre = FencedJournal(_h32("j-preauth"), chain_scope=("main", genesis))
    now_m = ch_m["now"]
    nonce_auth = "f" * 64
    jm_pre.auth_nonces[nonce_auth] = {"expires_at": now_m + 60, "issued_at": now_m - 10, "purpose": "auth-challenge", "service_id": "https://app.example.com", "used": False}
    bad_ch_p = {
        "auth_alg": "bip340",
        "auth_pubkey": km_bad["xonly"],
        "expires_at": now_m + 60,
        "genesis": genesis,
        "issued_at": now_m - 10,
        "name": "id/bob",
        "network": "main",
        "nonce": nonce_auth,
        "service_id": "https://app.example.com",
        "type": "seallink-auth-challenge/1",
    }
    bad_ch_env = sl.sign_envelope(bad_ch_p, [km_bad["sk"]])
    r_pre = v.verify_auth_challenge(bad_ch_env, _clean_ch(ch_m), jm_pre, "https://app.example.com", {"id/bob": man_s1}, auth_proof=None)
    assert (r_pre.verdict, r_pre.refusal_code) == ("REFUSE", "AUTH_KEY_UNPINNED"), r_pre
    assert len(jm_pre.manifest_heads) == 0, "pre-auth manifest-head MUST NOT be written on auth failure!"

    # 8. D18-H01: *.localhost rejected & allowed_fido2_origins never clears expected_hosts
    assert _rp_id_matches_service("localhost", "https://evil.localhost") is False
    assert _rp_id_matches_service("localhost", "http://localhost:8080") is True
    assert _service_expected_origin_entry("https://app.example.com:8443") == "https://app.example.com:8443"
    f_sk = sl.deterministic_p256_privkey("d18-w2-fido2")
    f_pub = sl.p256_compressed_pubkey(f_sk)
    # Verify non-empty allowed_fido2_origins STILL enforces expected_hosts (refuses sibling evil.example.com!)
    v_ao = Tier1Verifier(allowed_fido2_origins={"android:apk-key-hash:abc123"}, expected_rp_id="example.com", enabled_modules=ALL_OPTIONAL_MODULES)
    st_p = {
        "body_sha256": _h32("body"),
        "genesis": genesis,
        "issuer": {"name": "id/alice", "owner_policy": kn["owner_pol"], "registration": nreg},
        "locators": ["https://example.com/bio"],
        "network": "main",
        "not_after": now_m + 3600,
        "not_before": now_m - 60,
        "seq": 1,
        "statement_kind": "profile-section",
        "subject": {"section_kind": "example.com/bio", "visibility": "public"},
        "type": "seallink-statement/1",
    }
    st_env_evil = sl.sign_envelope(st_p, [f_sk], policy_pks=[f_pub], m=1, alg="fido2-es256", rp_id="example.com", origin="https://evil.example.com")
    r_f_evil = v_ao.verify_statement(st_env_evil, _clean_ch(ch_n), expected_policy={"alg": "fido2-es256", "m": 1, "pks": [f_pub], "rp_id": "example.com"})
    assert (r_f_evil.verdict, r_f_evil.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), r_f_evil
    st_env_ok = sl.sign_envelope(st_p, [f_sk], policy_pks=[f_pub], m=1, alg="fido2-es256", rp_id="example.com", origin="https://example.com")
    r_f_ok = v_ao.verify_statement(st_env_ok, _clean_ch(ch_n), expected_policy={"alg": "fido2-es256", "m": 1, "pks": [f_pub], "rp_id": "example.com"})
    assert r_f_ok.verdict == "ADMIT", r_f_ok

    # 9. D18-DEC-2 + D18-B06 + D18-M06 + D18-B07: 0x13 T_offer consent, withheld B_2 uniform RECOVERY_FORBIDDEN + on-chain awaiting_activation, trailing-space 0x0c, guardian halt_pending
    ch_o = _make_chain(tip_h=750500)
    ki_o, ki_cred = _kp("orig-iss-o"), _kp("orig-iss-cred")
    kb1_o, kb2_o, kb3_o = _kp("b1-own"), _kp("b2-own"), _kp("b3-own")
    k_bs, k_ss = _kp("bseal"), _kp("sseal")
    iss_reg = {"txid": _h32("orig-iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg}
    iss_role_pin = {**iss_pin, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    _add_name(ch_o, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)
    bseal_tx, sseal_tx = _h32("bseal-tx"), _h32("sseal-tx")
    _add_tx(ch_o, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch_o, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kb1_o["owner_pol"]},
        "genesis": genesis,
        "issuer": iss_role_pin,
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("orig-req-1"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kb1_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    _add_tx(ch_o, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())
    b1_reg = {"txid": _h32("b1-fu"), "vout": 0}
    b1_obj = {"binding_mode": "initial", "genesis": genesis, "name": "id/b1", "network": "main", "origin_id": oid, "owner_policy": kb1_o["owner_pol"], "registration": b1_reg, "seq": 1, "type": "seallink-name-binding/1"}
    b1_id = sl.object_id(b1_obj)
    bind_tx = _h32("b1-bind-tx")
    ch_o["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    _add_tx(ch_o, bind_tx, 748500, {}, inputs=[_w_input(ch_o, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, b1_id).hex())
    b2_reg = {"txid": _h32("b2-fu"), "vout": 0}
    offer_tx = _h32("b2-offer-tx")
    _add_tx(ch_o, offer_tx, 748900, {"1": {"script_pubkey_hex": kb2_o["p2wpkh_spk"], "value_sat": 1000}})
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": offer_tx, "vout": 1},
        "delay_blocks": 144,
        "genesis": genesis,
        "name": "id/b2",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kb2_o["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    tx13_id = _h32("b1-tx13")
    frame_13 = sl.encode_opreturn(0x13, b2_id, b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=b2_reg["vout"], delay_blocks=144).hex()
    _add_name(ch_o, "id/b1", b1_reg, kb1_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": tx13_id, "confirmed_height": 749000, "value": {}, "opreturn_hex": frame_13}
    ])
    _add_name(ch_o, "id/b2", b2_reg, kb2_o["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer_tx, "confirmed_height": 748900, "value": {}}
    ])
    # (9a) Unconsented 0x13 (tx13 does NOT spend b2_reg owner script!) -> rejected on-chain -> B_1 stays active!
    _add_tx(ch_o, tx13_id, 749000, {}, inputs=[_w_input(ch_o)], opreturn_hex=frame_13, version=0x7100)
    v_orig = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    ob_o = {"name_binding": b1_obj, "name_binding_txid": bind_tx, "origin": orig_env, "origin_anchor_txid": orig_atx}
    st_uncons, err_uncons = v_orig.verify_origin_and_status(ob_o, _clean_ch(ch_o))
    assert err_uncons is None and st_uncons is not None and st_uncons["binding"]["name"] == "id/b1", (st_uncons, err_uncons)
    assert st_uncons["voluntary_rebind_events"][0]["outcome"] == "rejected"

    # (9b) Consented 0x13 (spends offer_tx:1) -> during [h_13, h_13+D) EVEN WITH B_2 WITHHELD -> uniform RECOVERY_FORBIDDEN!
    _add_tx(ch_o, tx13_id, 749000, {}, inputs=[_w_input(ch_o), _w_input(ch_o, offer_tx, 1, key_info=kb2_o)], opreturn_hex=frame_13, version=0x7100)
    _, err_pend = v_orig.verify_origin_and_status(ob_o, _clean_ch(ch_o), at_height=749050)
    assert err_pend == "RECOVERY_FORBIDDEN", err_pend

    # (9c) At maturity 749144 with B_2 WITHHELD & NO Step-3 activation yet -> B_2 -> B_3 0x13 MUST BE REJECTED (zero split-brain!)
    b3_reg = {"txid": _h32("b3-fu"), "vout": 0}
    offer3_tx = _h32("b3-offer-tx")
    _add_tx(ch_o, offer3_tx, 749100, {"1": {"script_pubkey_hex": kb3_o["p2wpkh_spk"], "value_sat": 1000}})
    _add_name(ch_o, "id/b3", b3_reg, kb3_o["owner_pol"], {}, first_h=749050, upd_h=749080, extra_updates=[
        {"txid": offer3_tx, "confirmed_height": 749100, "value": {}}
    ])
    b3_id = _h32("b3-cand")
    tx13_b3 = _h32("b2-to-b3-tx13")
    frame_13_b3 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_reg["txid"], b2_reg_vout=b3_reg["vout"], delay_blocks=144).hex()
    _add_tx(ch_o, tx13_b3, 749200, {}, inputs=[_w_input(ch_o), _w_input(ch_o, offer3_tx, 1, key_info=kb3_o)], opreturn_hex=frame_13_b3, version=0x7100)
    ch_o_s3 = copy.deepcopy(ch_o)
    _add_name(ch_o_s3, "id/b2", b2_reg, kb2_o["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
        {"txid": tx13_b3, "confirmed_height": 749200, "value": {}, "opreturn_hex": frame_13_b3},
    ])
    # Without B_2 JSON: awaiting_activation is True -> tx13_b3 is REJECTED -> stops at B_2 (ORIGIN_STATUS_INCOMPLETE), NOT B_3!
    _, err_no_b2 = v_orig.verify_origin_and_status(ob_o, _clean_ch(ch_o_s3), at_height=749400)
    assert err_no_b2 == "ORIGIN_STATUS_INCOMPLETE", err_no_b2
    # With B_2 JSON: ALSO rejects tx13_b3 and stays at B_2 awaiting activation (ORIGIN_BINDING_INVALID) -> ZERO split-brain!
    ob_with_b2 = {**ob_o, "voluntary_rebind_bindings": [b2_obj]}
    _, err_with_b2 = v_orig.verify_origin_and_status(ob_with_b2, _clean_ch(ch_o_s3), at_height=749400)
    assert err_with_b2 == "ORIGIN_BINDING_INVALID", err_with_b2

    # (9d) Phase 2b exact same-height Step-3 activation (h_act == h_13 + D == 749144) succeeds!
    ch_o_p2b = copy.deepcopy(ch_o)
    _add_name(ch_o_p2b, "id/b2", b2_reg, kb2_o["owner_pol"], {}, first_h=748700, upd_h=748800, extra_updates=[
        {"txid": offer_tx, "confirmed_height": 748900, "value": {}},
        {"txid": _h32("b2-act-same-h"), "confirmed_height": 749144, "value": {"link": {"origin": oid}}},
    ])
    st_p2b, err_p2b = v_orig.verify_origin_and_status(ob_with_b2, _clean_ch(ch_o_p2b), at_height=749144)
    assert err_p2b is None and st_p2b is not None and st_p2b["binding"]["name"] == "id/b2", (st_p2b, err_p2b)

    # (9e) D18-M06: bytes recovery binding under nr.mode == "none" refused RECOVERY_FORBIDDEN
    fake_rec_b = sl.jcs_encode({
        "binding_mode": "recovery",
        "genesis": genesis,
        "name": "id/b2",
        "network": "main",
        "next_recovery_policy": {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kb1_o["pk33"], kb2_o["pk33"])},
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": kb2_o["owner_pol"],
        "registration": b2_reg,
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    })
    _, err_m06 = v_orig.verify_origin_and_status({**ob_o, "recovery_bindings": [fake_rec_b]}, _clean_ch(ch_o), at_height=748950)
    assert err_m06 == "RECOVERY_FORBIDDEN", err_m06
    assert Tier1Verifier._origin_bundle_references_reg({"name_binding": sl.jcs_encode(b1_obj)}, b1_reg) is True

    # (9f) D18-B07: Guardian lawful active -> vacant spend at mempool depth 0 & shallow depth < operator_min_depth -> halt_pending (0 closures, non-signing!)
    ch_g = _make_chain(tip_h=750000)
    _add_name(ch_g, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)
    kd, ka, kc, kg1_o, kg1_gr, kg1_s, kw_o = _kp("disp"), _kp("arb"), _kp("chal"), _kp("g1-o"), _kp("g1-gr"), _kp("g1-s"), _kp("ward-o")
    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    _add_name(ch_g, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk = sl.compile_script_policy(vac_pol)[0].hex()
    ros_tx, vac_tx, rseal_tx = _h32("ros-tx"), _h32("vac-tx"), _h32("rseal-tx")
    _add_tx(ch_g, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch_g, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    _add_tx(ch_g, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    _add_tx(ch_g, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    _add_tx(ch_g, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    disc_salt = _h32("g1-disc-salt")
    q_one = {"den": 1, "min": 1, "num": 1}
    w_orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": genesis,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "agent",
        "request_sha256": _h32("w-orig-req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    w_orig_env = sl.sign_envelope(w_orig_p, [ki_cred["sk"]])
    w_oid = sl.object_id(w_orig_p)
    w_atx = _h32("w-orig-atx")
    _add_tx(ch_g, w_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(w_orig_env)).hex())
    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {"binding_mode": "initial", "genesis": genesis, "name": "id/ward1", "network": "main", "origin_id": w_oid, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    w_bind_tx = _h32("w-bind-tx")
    ch_g["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    _add_tx(ch_g, w_bind_tx, 748500, {}, inputs=[_w_input(ch_g, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd)).hex())
    _add_name(ch_g, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": w_oid}}, first_h=748400, upd_h=748600)
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk = sl.compile_script_policy(act_pol)[0].hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": genesis,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": w_oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_assent_p = {
        "expires_at": ch_g["block_times"]["748700"] + 3600,
        "genesis": genesis,
        "issued_at": ch_g["block_times"]["748700"] - 60,
        "network": "main",
        "nonce": _h32("g1-assent-n"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": sl.object_id(g1_rec_p),
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_assent_env = sl.sign_envelope(g1_assent_p, [kg1_gr["sk"]])
    act_tx = _h32("g1-act-tx")
    ch_g["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    vac_ws = sl.compile_script_policy(vac_pol)[1]
    assert vac_ws is not None
    _add_tx(
        ch_g, act_tx, 748700,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )
    # Mempool lawful active -> vacant spend (depth 0 < operator_min_depth=6)
    halt_tx = _h32("g1-halt-mempool")
    ch_g["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_g["txs"][halt_tx] = {"in_mempool": True, "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}}
    v_w6 = Tier1Verifier(operator_min_depth=6, trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES)
    jg = FencedJournal(_h32("j-guard"), chain_scope=("main", genesis))
    ob_g = {
        "guardian_assents": [g1_assent_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": w_orig_env,
        "origin_anchor_txid": w_atx,
    }
    wst_g, err_g = v_w6.verify_origin_and_status(ob_g, _clean_ch(ch_g), journal=jg)
    assert err_g is None and wst_g is not None and wst_g["slots"][1]["state"] == "halt_pending", (wst_g, err_g)
    # Also test shallow confirmed lawful active -> vacant spend (depth 1 < operator_min_depth=6) -> halt_pending, 0 closures!
    ch_g_sh = copy.deepcopy(ch_g)
    _add_tx(ch_g_sh, halt_tx, 750000, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}, inputs=[{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [sig_hex, "", sl.compile_script_policy(act_pol)[1].hex()]}])
    jg_sh = FencedJournal(_h32("j-guard-sh"), chain_scope=("main", genesis))
    wst_g_sh, err_g_sh = v_w6.verify_origin_and_status(ob_g, _clean_ch(ch_g_sh), journal=jg_sh)
    assert err_g_sh is None and wst_g_sh is not None and wst_g_sh["slots"][1]["state"] == "halt_pending", (wst_g_sh, err_g_sh)
    assert len(jg_sh.closures) == 0, "shallow confirmed halt_pending MUST NOT write SEAL_SPENT closure!"

    # (9g) D18-B06: Valid recovery binding + trailing-space duplicate bytes copy does NOT poison rec_by_id!
    ch_b06 = copy.deepcopy(ch_g)
    ch_b06["txs"][act_tx]["outputs"]["1"].pop("spent_by_txid", None)
    ch_b06["txs"].pop(halt_tx, None)
    b06_reg = {"txid": _h32("b06-fu"), "vout": 0}
    kb06 = _kp("b06-owner")
    rseal2_tx = _h32("b06-rec-tx")
    b06_rec_obj = {
        "binding_mode": "recovery", "genesis": genesis, "name": "id/ward-rec", "network": "main",
        "next_recovery_policy": vac_pol, "next_recovery_vout": 1, "origin_id": w_oid,
        "owner_policy": kb06["owner_pol"], "registration": b06_reg, "seq": 2,
        "supersedes_binding_id": sl.object_id(w_bnd), "type": "seallink-name-binding/1",
    }
    b06_id = sl.object_id(b06_rec_obj)
    ch_b06["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rseal2_tx
    _add_tx(
        ch_b06, rseal2_tx, 749000, {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x0c, b06_id).hex(),
    )
    _add_name(ch_b06, "id/ward-rec", b06_reg, kb06["owner_pol"], {"link": {"origin": w_oid}}, first_h=748800, upd_h=749200)
    ob_b06 = {**ob_g, "recovery_bindings": [b06_rec_obj, sl.jcs_encode(b06_rec_obj) + b" "]}
    wst_b06, err_b06 = v_w6.verify_origin_and_status(ob_b06, _clean_ch(ch_b06))
    assert err_b06 is None and wst_b06 is not None and wst_b06["binding"]["name"] == "id/ward-rec", (wst_b06, err_b06)

    # (9h) D18-M02: Unknown forward-critical 0x15..0x1f frame on name history propagates ORIGIN_STATUS_INCOMPLETE!
    ch_m02 = copy.deepcopy(ch_o)
    fwd_frame = (b"\x6a\x05SLNK\x15\x22\x01" + bytes.fromhex(_h32("fwd-c")) + b"\x00").hex()
    _add_name(ch_m02, "id/b1", b1_reg, kb1_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600, extra_updates=[
        {"txid": _h32("b1-fwd15"), "confirmed_height": 748800, "value": {}, "opreturn_hex": fwd_frame}
    ])
    _, err_m02 = v_orig.verify_origin_and_status(ob_o, _clean_ch(ch_m02), at_height=748900)
    assert err_m02 == "ORIGIN_STATUS_INCOMPLETE", err_m02

    # 10. D18-DEC-3 + D18-B08: 0x14 incremental checkpoints_peaks[] & cumulative_entries_count + 65th stateful handover + predecessor equivocation!
    ch_l = _make_chain(tip_h=750100)
    kl_o, kl_n, kl_s = _kp("log-o"), _kp("log-n"), _kp("log-s")
    l_reg = {"txid": _h32("log-fu"), "vout": 0}
    l_pin = {"name": "id/notary1", "owner_policy": kl_o["owner_pol"], "registration": l_reg, "role_policy": {"m": 1, "pks": [kl_n["xonly"]]}}
    _add_name(ch_l, "id/notary1", l_reg, kl_o["owner_pol"], {"link": {"notary": kl_n["xonly"]}}, first_h=748000, upd_h=748100)
    gen_tx = _h32("log-gen")
    _add_tx(ch_l, gen_tx, 749000, {"0": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    lid0 = sl.compute_log_id("main", genesis, "notary", "id/notary1", l_reg, gen_op)
    cp1_p = {
        "batch_count": 1, "batch_root": _h32("b1"), "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": genesis, "genesis_seal_outpoint": gen_op, "issuer": l_pin,
        "log_id": lid0, "network": "main", "next_log_policy": kl_s["owner_pol"], "next_log_vout": 1,
        "prev_log_outpoint": gen_op, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [kl_n["sk"]])
    cp1_tx = _h32("cp1-tx")
    ch_l["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = cp1_tx
    _add_tx(ch_l, cp1_tx, 749010, {"1": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch_l, gen_tx, 0, key_info=kl_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex())
    jl = FencedJournal(_h32("j-log"), chain_scope=("main", genesis))
    r_cp1 = v.verify_log_checkpoint(cp1_env, cp1_tx, _clean_ch(ch_l), journal=jl)
    assert r_cp1.verdict == "ADMIT", r_cp1
    assert jl.log_heads[lid0]["checkpoints_peaks"] == [] and jl.log_heads[lid0]["cumulative_entries_count"] == 1

    # Tampered checkpoints_root on seq=2 MUST persist LOG_COMPROMISED!
    cp1_sid = sl.checkpoint_state_id(cp1_p)
    cp2_bad_p = {
        "batch_count": 2, "batch_root": _h32("b2"), "checkpoints_root": _h32("forged-cp-root"),
        "cumulative_entries_count": 3, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": genesis, "genesis_seal_outpoint": gen_op, "issuer": l_pin,
        "log_id": lid0, "network": "main", "next_log_policy": kl_s["owner_pol"], "next_log_vout": 1,
        "prev_checkpoint_id": cp1_sid, "prev_log_outpoint": {"txid": cp1_tx, "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2_bad_env = sl.sign_envelope(cp2_bad_p, [kl_n["sk"]])
    cp2_bad_tx = _h32("cp2-bad-tx")
    ch_l_bad = copy.deepcopy(ch_l)
    ch_l_bad["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = cp2_bad_tx
    _add_tx(ch_l_bad, cp2_bad_tx, 749020, {"1": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch_l_bad, cp1_tx, 1, key_info=kl_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp2_bad_env)).hex())
    jl_bad = copy.deepcopy(jl)
    r_cp2_bad = v.verify_log_checkpoint(cp2_bad_env, cp2_bad_tx, _clean_ch(ch_l_bad), journal=jl_bad)
    assert (r_cp2_bad.verdict, r_cp2_bad.refusal_code) == ("REFUSE", "LOG_COMPROMISED"), r_cp2_bad
    assert jl_bad.lookup_closure({"log_id": lid0, "role": "notary", "subject_kind": "log"}) is not None

    # Predecessor equivocation (is_head=False) MUST ALSO persist LOG_COMPROMISED!
    cp1_eq_p = {**cp1_p, "batch_root": _h32("b1-equivoc")}
    cp1_eq_env = sl.sign_envelope(cp1_eq_p, [kl_n["sk"]])
    cp1_eq_tx = _h32("cp1-eq-tx")
    ch_l_eq = copy.deepcopy(ch_l)
    ch_l_eq["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = cp1_eq_tx
    _add_tx(ch_l_eq, cp1_eq_tx, 749011, {"1": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch_l_eq, gen_tx, 0, key_info=kl_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp1_eq_env)).hex())
    jl_eq = copy.deepcopy(jl)
    r_eq = v.verify_log_checkpoint(cp1_eq_env, cp1_eq_tx, _clean_ch(ch_l_eq), journal=jl_eq, is_head=False)
    assert (r_eq.verdict, r_eq.refusal_code) == ("REFUSE", "LOG_COMPROMISED"), r_eq

    # 65th stateful handover succeeds when terminal ancestors L_0..L_64 are persisted in FencedJournal!
    jl_65 = FencedJournal(_h32("j-ho65"), chain_scope=("main", genesis))
    prev_lid = None
    prev_tx_id = gen_tx
    prev_vout = 0
    for idx_ho in range(66):
        g_op_i = {"txid": prev_tx_id, "vout": prev_vout}
        lid_i = sl.compute_log_id(
            "main", genesis, "notary", "id/notary1", l_reg, g_op_i,
            predecessor_log_id=prev_lid,
            predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT if prev_lid is not None else None,
        )
        is_last = idx_ho == 65
        cp_i_p: dict[str, Any] = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": genesis, "genesis_seal_outpoint": g_op_i, "issuer": l_pin,
            "log_id": lid_i, "network": "main", "prev_log_outpoint": g_op_i,
            "role": "notary", "seq": 1, "terminal": not is_last, "type": "seallink-log-checkpoint/1",
        }
        if prev_lid is not None:
            cp_i_p["predecessor_log_id"] = prev_lid
            cp_i_p["predecessor_terminal_denials_root"] = sl.SMT_EMPTY_ROOT
        if is_last:
            cp_i_p["next_log_policy"] = kl_s["owner_pol"]
            cp_i_p["next_log_vout"] = 1
        else:
            cp_i_p["handover_next_policy"] = kl_s["owner_pol"]
            cp_i_p["handover_next_vout"] = 1
        cp_i_env = sl.sign_envelope(cp_i_p, [kl_n["sk"]])
        cp_i_tx = _h32(f"ho65-tx-{idx_ho}")
        if is_last:
            # Put L_64's outpoint + L_65's tx on chain and verify L_65 with 0 cold hops!
            _add_tx(ch_l, prev_tx_id, 749900, {"1": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": cp_i_tx}})
            _add_tx(ch_l, cp_i_tx, 749905, {"1": {"script_pubkey_hex": kl_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[_w_input(ch_l, prev_tx_id, 1, key_info=kl_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_i_env)).hex())
            r_ho65 = v.verify_log_checkpoint(cp_i_env, cp_i_tx, _clean_ch(ch_l), journal=jl_65)
            assert r_ho65.verdict == "ADMIT", r_ho65
        else:
            lh_i = {
                "block_hash": _bh(749800 + idx_ho),
                "checkpoint_id": sl.content_addr(cp_i_env),
                "checkpoint_object_id": sl.object_id(cp_i_p),
                "checkpoint_state_id": sl.checkpoint_state_id(cp_i_p),
                "checkpoint_txid": cp_i_tx,
                "checkpoints_peaks": [],
                "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
                "confirmed_height": 749800 + idx_ho,
                "cumulative_entries_count": 0,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "handover_next_outpoint": {"txid": cp_i_tx, "vout": 1},
                "handover_next_policy": kl_s["owner_pol"],
                "issuer_name": "id/notary1",
                "issuer_registration": l_reg,
                "log_id": lid_i,
                "max_seq": 1,
                "role": "notary",
                "terminal": True,
            }
            if prev_lid is not None:
                lh_i["predecessor_log_id"] = prev_lid
            jl_65.append("log-head", lh_i)
            prev_lid = lid_i
            prev_tx_id = cp_i_tx
            prev_vout = 1

    # 11. D18-DEC-7B: Anchored assent freshness uses block_time_lag_slack_seconds (7200) while live assent uses 0
    ch_a = _make_chain()
    ka1, ka2 = _kp("party1"), _kp("party2")
    c_obj = {
        "clause_commitments": [_h32("cl0")],
        "contract_salt": _h32("csalt"),
        "genesis": genesis,
        "network": "main",
        "parties": [
            {"party_id": "p1", "role": "a", "signing_policy": {"m": 1, "pks": [ka1["xonly"]]}},
            {"party_id": "p2", "role": "b", "signing_policy": {"m": 1, "pks": [ka2["xonly"]]}},
        ],
        "profile": "test/v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749000},
    }
    cid = sl.object_id(c_obj)
    anc_t = ch_a["now"] - 10000
    a_p_slack_ok = {"expires_at": anc_t + 10000, "genesis": genesis, "issued_at": anc_t + 7200, "network": "main", "nonce": _h32("a1-nonce"), "party_id": "p1", "party_role": "a", "target_id": cid, "target_type": "seallink-contract/1", "type": "seallink-assent/1"}
    a_p_slack_bad = {**a_p_slack_ok, "issued_at": anc_t + 7201}
    assert v.verify_assent(sl.sign_envelope(a_p_slack_ok, [ka1["sk"]]), c_obj, None, _clean_ch(ch_a), anchor_time=anc_t).verdict == "ADMIT"
    assert v.verify_assent(sl.sign_envelope(a_p_slack_bad, [ka1["sk"]]), c_obj, None, _clean_ch(ch_a), anchor_time=anc_t).refusal_code == "CONTRACT_ASSENT_INVALID"
    a_p_live_future = {**a_p_slack_ok, "issued_at": ch_a["now"] + 1, "expires_at": ch_a["now"] + 3600}
    assert v.verify_assent(sl.sign_envelope(a_p_live_future, [ka1["sk"]]), c_obj, None, _clean_ch(ch_a)).refusal_code == "CONTRACT_ASSENT_INVALID"

    # 12. D18-H04: verify_termination enforces arbiter_or_both witness branch match & arbiter/party pubkey-set disjointness
    k_arb = _kp("term-arb")
    aob_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": min(ka1["pk33"], ka2["pk33"]), "arbiter": k_arb["pk33"], "b": max(ka1["pk33"], ka2["pk33"])}}
    aob_spk, aob_ws = sl.compile_script_policy(aob_pol)
    assert aob_ws is not None
    c_seal_tx = _h32("c-seal-tx")
    c_obj_t = {
        **c_obj,
        "arbiter_signing_policy": {"m": 1, "pks": [k_arb["xonly"]]},
        "seal": {"script_policy": aob_pol, "txid": c_seal_tx, "vout": 0},
    }
    cid_t = sl.object_id(c_obj_t)
    term_p_arb = {"contract_id": cid_t, "genesis": genesis, "issued_at": ch_a["now"] - 60, "network": "main", "reason": "ruling", "termination_branch": "arbiter", "type": "seallink-termination/1"}
    term_env_arb = sl.sign_envelope(term_p_arb, [k_arb["sk"]])
    term_sp_tx = _h32("term-sp-tx")
    _add_tx(ch_a, c_seal_tx, 749100, {"0": {"script_pubkey_hex": aob_spk.hex(), "spent_by_txid": term_sp_tx, "value_sat": 1000}})
    # Forged branch: arbiter termination_branch="arbiter" trying to use selector "01" (both_together branch) -> CHAIN_FRAME_INVALID!
    _add_tx(ch_a, term_sp_tx, 749200, {}, inputs=[{"prev_txid": c_seal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", sig_hex, sig_hex, "01", aob_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x08, sl.signing_digest(term_p_arb).hex()).hex())
    r_tb_bad = v.verify_termination(term_env_arb, c_obj_t, _clean_ch(ch_a), spend_txid=term_sp_tx)
    assert (r_tb_bad.verdict, r_tb_bad.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_tb_bad
    # Correct arbiter branch selector "" -> ADMIT!
    _add_tx(ch_a, term_sp_tx, 749200, {}, inputs=[{"prev_txid": c_seal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [sig_hex, "", aob_ws.hex()]}], opreturn_hex=sl.encode_opreturn(0x08, sl.signing_digest(term_p_arb).hex()).hex())
    r_tb_ok = v.verify_termination(term_env_arb, c_obj_t, _clean_ch(ch_a), spend_txid=term_sp_tx)
    assert r_tb_ok.verdict == "ADMIT", r_tb_ok
    # Overlapping party key inside 1-of-2 arbiter policy -> WIRE_SIGNATURE!
    c_obj_overlap = {**c_obj_t, "arbiter_signing_policy": {"m": 1, "pks": sorted([ka1["xonly"], k_arb["xonly"]])}}
    term_p_ov = {**term_p_arb, "contract_id": sl.object_id(c_obj_overlap)}
    term_env_ov = sl.sign_envelope(term_p_ov, [ka1["sk"]], policy_pks=c_obj_overlap["arbiter_signing_policy"]["pks"], m=1)
    r_ov = v.verify_termination(term_env_ov, c_obj_overlap, _clean_ch(ch_a))
    assert (r_ov.verdict, r_ov.refusal_code) == ("REFUSE", "WIRE_SIGNATURE"), r_ov

    # 13. D18-DEC-5: Tier-2 SPV Page-1 header bridge (has_more=True non-authorizing vs has_more=False refused)
    v_rt = Tier1Verifier(pinned_network="regtest", pinned_genesis=rt_genesis, enabled_modules=ALL_OPTIONAL_MODULES)
    # Build minimal valid regtest height-0 header matching rt_genesis
    rt_gen_hdr = struct.pack(
        "<I32s32sIII",
        1,
        b"\x00" * 32,
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1296688602,
        0x207FFFFF,
        2,
    )
    assert sl.dsha256(rt_gen_hdr)[::-1].hex() == rt_genesis
    p1_bridge = {
        "genesis": rt_genesis,
        "has_more": True,
        "headers": [{"header_hex": rt_gen_hdr.hex(), "height": 0}],
        "limit": 10,
        "name": "id/rt-bridge",
        "network": "regtest",
        "next_header_checkpoint": {
            "block_hash": rt_genesis,
            "epoch_start_time": 1296688602,
            "height": 0,
            "nbits_hex": f"{0x207FFFFF:08x}",
            "recent_11_times": [1296688602],
        },
        "registration": {"txid": _h32("rt-fu"), "vout": 0},
        "type": "seallink-tier2-name-history/1",
        "updates": [],
    }
    r_br = v_rt.verify_tier2_name_history_page(p1_bridge, kn["owner_pol"])
    assert r_br.verdict == "ADMIT" and r_br.details["bridged_pre_registration"] is True and r_br.details["next_cursor"] is None and r_br.details["final_owner_policy"] is None, r_br
    r_br_bad = v_rt.verify_tier2_name_history_page({**p1_bridge, "has_more": False}, kn["owner_pol"])
    assert (r_br_bad.verdict, r_br_bad.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_br_bad

    # 14. D18-DEC-6 + D18-H03: verify_migration label binding + stage validates dest_executor
    ch_mig = _make_chain()
    k_src_o, k_src_r = _kp("mig-src-o"), _kp("mig-src-r")
    k_dst_o, k_dst_r = _kp("mig-dst-o"), _kp("mig-dst-r")
    k_h_o, k_h_g = _kp("mig-h-o"), _kp("mig-h-g")
    s_reg, d_reg, h_reg = {"txid": _h32("ms-fu"), "vout": 0}, {"txid": _h32("md-fu"), "vout": 0}, {"txid": _h32("mh-fu"), "vout": 0}
    src_pin = {"name": "id/src", "owner_policy": k_src_o["owner_pol"], "registration": s_reg}
    dst_pin = {"name": "id/dst", "owner_policy": k_dst_o["owner_pol"], "registration": d_reg}
    h_pin = {"name": "id/holder", "owner_policy": k_h_o["owner_pol"], "registration": h_reg}
    s_man = {"network": "main", "owner": "id/src", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://src.example.com/sl", "receipt_key": k_src_r["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("stls")}, "type": "seallink-manifest/1"}
    d_man = {"network": "main", "owner": "id/dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst.example.com/sl", "receipt_key": k_dst_r["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("dtls")}, "type": "seallink-manifest/1"}
    h_man_wrong_lbl = {"network": "main", "owner": "id/holder", "providers": [{"label": "work", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    h_man_ok = {"network": "main", "owner": "id/holder", "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    _add_name(ch_mig, "id/src", s_reg, k_src_o["owner_pol"], {"m": {"h": sl.content_addr(s_man), "s": 1}})
    _add_name(ch_mig, "id/dst", d_reg, k_dst_o["owner_pol"], {"m": {"h": sl.content_addr(d_man), "s": 1}})
    _add_name(ch_mig, "id/holder", h_reg, k_h_o["owner_pol"], {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man_ok), "s": 1}})
    mid = _h32("mig-1")
    inv_ok_d = {"holder_name": "id/holder", "items": [], "label": "inbox", "migration_id": mid, "service_type": "mail"}
    inv_sha = sl.sha256(sl.jcs_encode(inv_ok_d)).hex()
    mig_p = {
        "dest_executor": dst_pin, "genesis": genesis, "holder": h_pin, "inventory_sha256": inv_sha,
        "issued_at": ch_mig["now"] - 60, "journal_commitment": _h32("jcom"), "journal_pos": 1,
        "label": "inbox", "migration_id": mid, "network": "main", "outstanding_exposure": [],
        "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
    j_mig = FencedJournal(_h32("j-mig"), chain_scope=("main", genesis))
    # Stage refuses if dest_executor does not exist on-chain (D18-H03)!
    ch_mig_nodst = copy.deepcopy(ch_mig)
    del ch_mig_nodst["names"]["id/dst"]
    eb_stage = {"inventory": inv_ok_d, "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1}
    r_st_nodst = v.verify_migration(mig_env, eb_stage, j_mig, _clean_ch(ch_mig_nodst), {"id/src": s_man}, mode="stage")
    assert (r_st_nodst.verdict, r_st_nodst.refusal_code) == ("REFUSE", "NAME_NOT_FOUND"), r_st_nodst
    # Stage succeeds when dest_executor is valid & autonomous, with ZERO journal writes!
    r_st_ok = v.verify_migration(mig_env, eb_stage, j_mig, _clean_ch(ch_mig), {"id/src": s_man}, mode="stage")
    assert r_st_ok.verdict == "ADMIT" and len(j_mig.entries) == 0, r_st_ok
    # Activate with wrong holder.manifest.providers[].label refuses SERVICE_PROVIDER_UNBOUND (D18-DEC-6)!
    f_stmt_env = sl.sign_envelope({
        "genesis": genesis, "issuer": src_pin, "network": "main",
        "not_after": ch_mig["now"] + 3600, "not_before": ch_mig["now"] - 60, "seq": 1, "statement_kind": "migration-fence",
        "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1},
        "type": "seallink-statement/1",
    }, [k_src_r["sk"]])
    d_stmt_env = sl.sign_envelope({
        "genesis": genesis, "issuer": dst_pin, "network": "main",
        "not_after": ch_mig["now"] + 3600, "not_before": ch_mig["now"] - 60, "seq": 1, "statement_kind": "migration-accept",
        "subject": {"holder": h_pin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }, [k_dst_r["sk"]])
    h_assent_env = sl.sign_envelope({
        "expires_at": ch_mig["now"] + 3600, "genesis": genesis, "issued_at": ch_mig["now"] - 60,
        "network": "main", "nonce": _h32("h-assent-n"), "party_id": "holder", "party_name": "id/holder", "party_role": "holder",
        "target_id": sl.object_id(mig_p), "target_type": "seallink-migration/1", "type": "seallink-assent/1",
    }, [k_h_g["sk"]])
    eb_act = {"dest_accept_stmt": d_stmt_env, "fencing_statement": f_stmt_env, "holder_assent": h_assent_env, "inventory": inv_ok_d, "source_journal_commitment": mig_p["journal_commitment"], "source_journal_pos": 1}
    ch_mig_wlbl = copy.deepcopy(ch_mig)
    _add_name(ch_mig_wlbl, "id/holder", h_reg, k_h_o["owner_pol"], {"link": {"grant": k_h_g["xonly"]}, "m": {"h": sl.content_addr(h_man_wrong_lbl), "s": 1}})
    r_wlbl = v.verify_migration(mig_env, eb_act, FencedJournal(_h32("j-mig-w"), chain_scope=("main", genesis)), _clean_ch(ch_mig_wlbl), {"id/src": s_man, "id/dst": d_man, "id/holder": h_man_wrong_lbl}, mode="activate", local_executor_pin=dst_pin)
    assert (r_wlbl.verdict, r_wlbl.refusal_code) == ("REFUSE", "SERVICE_PROVIDER_UNBOUND"), r_wlbl
    r_act_ok = v.verify_migration(mig_env, eb_act, FencedJournal(_h32("j-mig-ok"), chain_scope=("main", genesis)), _clean_ch(ch_mig), {"id/src": s_man, "id/dst": d_man, "id/holder": h_man_ok}, mode="activate", local_executor_pin=dst_pin)
    assert r_act_ok.verdict == "ADMIT", r_act_ok

    # 15. D18-B12: Python-internal FencedJournal CAS / bind_chain / check_continuity / _normalize_qkey / commit_result unit invariants
    # (Moved out of cross-language JSON vectors so schemas/runner-contract.schema.json stays 100% closed and language-neutral.)
    j_scope = ("main", genesis)
    jid_u = _h32("self-jcas")

    def _mk_ext() -> dict[str, Any]:
        return {
            "journal_id": jid_u,
            "network": j_scope[0],
            "genesis": j_scope[1],
            "pos": 0,
            "commitment": sl.journal_commit_init(jid_u, j_scope[0], j_scope[1]),
            "active_write_token": 1,
        }

    # (a) _normalize_qkey rejects malformed string
    try:
        _normalize_qkey("bad|key")
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER"
    # (b) bind_chain on non-empty journal & mismatched external witness
    j_bn = FencedJournal(jid_u, chain_scope=None)
    j_bn.pos = 1
    assert j_bn.bind_chain(*j_scope) == "CHAIN_MISMATCH"
    j_bew = FencedJournal(jid_u, external_witness={"journal_id": jid_u, "network": "regtest", "pos": 0, "active_write_token": 1}, chain_scope=None)
    assert j_bew.bind_chain(*j_scope) == "CHAIN_MISMATCH"
    # (c) check_continuity unbound, network mismatch, wrong jid, recovery fence exact boundaries
    assert FencedJournal(jid_u, chain_scope=None).check_continuity() == "JOURNAL_LOST"
    assert FencedJournal(jid_u, external_witness=dict(_mk_ext(), network="regtest"), chain_scope=j_scope).check_continuity() == "JOURNAL_LOST"
    assert FencedJournal(jid_u, external_witness=dict(_mk_ext(), journal_id=_h32("other-jid")), chain_scope=j_scope).check_continuity() == "JOURNAL_LOST"
    for r_mode, want_r in [("fenced", "JOURNAL_FENCED"), ("eq", "JOURNAL_FENCED"), ("gt", None)]:
        jr_c = FencedJournal(jid_u, chain_scope=j_scope)
        jr_c.append("recovery", {"fenced_at": 1795220000, "new_write_token": 2, "prev_write_token": 1})
        if r_mode == "eq":
            jr_c.append("boundary", {"block_hash": _h32("rb-h"), "block_height": 750000, "header_time": 1795227200})
        elif r_mode == "gt":
            jr_c.append("boundary", {"block_hash": _h32("rb-h"), "block_height": 750000, "header_time": 1795227201})
        assert jr_c.check_continuity() == want_r, (r_mode, jr_c.check_continuity())
    # (d) append on unbound journal & uncertain settlement with non-zero released
    try:
        FencedJournal(jid_u, chain_scope=None).append("recovery", {"fenced_at": 1795220000, "new_write_token": 2, "prev_write_token": 1})
        raise AssertionError("expected RuntimeError")
    except RuntimeError as exc:
        assert str(exc) == "JOURNAL_LOST"
    try:
        FencedJournal(jid_u, chain_scope=j_scope).append(
            "settlement",
            {"grant_id": _h32("g"), "invocation_id": _h32("i"), "outcome": "uncertain", "recorded_at": 1795220000, "settlements": [{"bucket_id": "term", "quota_key": "seallink/count|x|calls|term", "released": "1", "scope": "grant", "settled": "0"}]},
        )
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER"
    # (e) _record_closure_checked fenced / lost / non-code ValueError
    for cl_mode, want_cl in [("fenced", "JOURNAL_FENCED"), ("lost", "JOURNAL_LOST"), ("val", "WIRE_SIZE")]:
        ex_cl = _mk_ext()
        j_cl = FencedJournal(jid_u, external_witness=ex_cl, write_token=1, chain_scope=j_scope)
        if cl_mode == "fenced":
            ex_cl["active_write_token"] = 2
        elif cl_mode == "lost":
            ex_cl["journal_id"] = _h32("wrong-cl-jid")
        else:
            j_cl.append = lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("not-a-code"))  # type: ignore[method-assign]
        _, cerr = _record_closure_checked(j_cl, {"subject_id": _h32("cl-s"), "subject_kind": "grant"}, "SEAL_SPENT", observed_at=1795220000, observed_height=750000)
        assert cerr == want_cl, (cl_mode, cerr)
    # (f) CAS append wrong_jid / pos_ahead / wrong_commit
    for cas_m, cas_err_t, want_cas in [
        ("wrong_jid", RuntimeError, "JOURNAL_LOST"),
        ("pos_ahead", PermissionError, "JOURNAL_FENCED"),
        ("wrong_commit", RuntimeError, "JOURNAL_LOST"),
    ]:
        ex_cas = _mk_ext()
        ja_cas = FencedJournal(jid_u, external_witness=ex_cas, write_token=1, chain_scope=j_scope)
        if cas_m == "wrong_jid":
            ex_cas["journal_id"] = _h32("other-cas-jid")
        elif cas_m == "pos_ahead":
            ex_cas["pos"] = 1
        else:
            ex_cas["commitment"] = _h32("bad-cas-commit")
        try:
            ja_cas.append("recovery", {"fenced_at": 1795220001, "new_write_token": 1, "prev_write_token": 0})
            raise AssertionError(f"expected {cas_err_t}")
        except cas_err_t as exc:
            assert str(exc) == want_cas, (cas_m, exc)
    # (g) commit_result actual_quota_usage non-str/non-tuple key & duplicate normalized quota key -> WIRE_MEMBER
    k_q_o, k_q_g, k_q_a, k_q_r, k_q_s = _kp("jq-o"), _kp("jq-g"), _kp("jq-a"), _kp("jq-r"), _kp("jq-s")
    q_reg = {"txid": _h32("jq-reg"), "vout": 0}
    ch_q = _make_chain()
    q_hpin = {"name": "id/qhost", "owner_policy": k_q_o["owner_pol"], "registration": {"txid": _h32("jq-hreg"), "vout": 0}}
    q_aman = {"network": "main", "owner": "id/qalice", "providers": [{"label": "work", "provider": q_hpin, "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    q_aman_h = sl.content_addr(q_aman)
    _add_name(ch_q, "id/qalice", q_reg, k_q_o["owner_pol"], {"link": {"grant": k_q_g["xonly"]}, "m": {"h": q_aman_h, "s": 1}})
    q_rb = _h32("jq-rb")
    ch_q["blocks"][q_rb] = 749990
    q_fund, q_stx, q_itx = _h32("jq-fund"), _h32("jq-stx"), _h32("jq-itx")
    q_seal_pol = k_q_s["owner_pol"]
    q_g_p = {
        "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/qalice:work", "unit": "calls", "window": "term"}], "target": "mailbox:id/qalice:work", "where": {"folder": {"eq": "Invoices"}}}],
        "executor": {"key": k_q_r["xonly"], "name": "id/qhost"},
        "genesis": genesis,
        "issuer": {"name": "id/qalice", "owner_policy": k_q_o["owner_pol"], "registration": q_reg, "role_policy": {"m": 1, "pks": [k_q_g["xonly"]]}},
        "network": "main", "not_after_height": 755000, "not_before_height": 749990, "recent_block": q_rb,
        "recipient": {"key": k_q_a["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": q_seal_pol, "txid": q_stx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    q_g = sl.sign_envelope(q_g_p, [k_q_g["sk"]])
    q_gid = sl.object_id(q_g_p)
    q_iss_dig = sl.signing_digest({"genesis": genesis, "grant_content_addr": sl.content_addr(q_g), "grant_id": q_gid, "type": "seallink-issuance/1"}).hex()
    q_f_spk = sl.compile_script_policy(k_q_o["owner_pol"])[0].hex()
    q_s_spk = sl.compile_script_policy(q_seal_pol)[0].hex()
    ch_q["txs"][q_fund] = {"block_hash": _h32("jq-bf"), "block_time": ch_q["now"] - 600, "confirmed_height": 749980, "outputs": {"0": {"script_pubkey_hex": q_f_spk, "spent_by_txid": q_stx, "value_sat": 10000}}}
    ch_q["blocks"][_h32("jq-bf")] = 749980
    ch_q["txs"][q_stx] = {"block_hash": _h32("jq-bs"), "block_time": ch_q["now"] - 300, "confirmed_height": 749991, "inputs": [make_segwit_input(q_fund, 0, witness_extra=[k_q_o["pk33"]], prevout_script_pubkey_hex=q_f_spk)], "outputs": {"0": {"script_pubkey_hex": q_s_spk, "value_sat": 546}, "1": {"script_pubkey_hex": q_f_spk, "spent_by_txid": q_itx, "value_sat": 546}}}
    ch_q["blocks"][_h32("jq-bs")] = 749991
    ch_q["txs"][q_itx] = {"block_hash": _h32("jq-bi"), "block_time": ch_q["now"] - 120, "confirmed_height": 749992, "inputs": [make_segwit_input(q_stx, 1, witness_extra=[k_q_o["pk33"]], prevout_script_pubkey_hex=q_f_spk)], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x01, q_iss_dig).hex(), "value_sat": 0}}}
    ch_q["blocks"][_h32("jq-bi")] = 749992
    q_ecfg = {
        "actions": ["mail/read"],
        "key": k_q_r["xonly"],
        "mailbox_bindings": {"mailbox:id/qalice:work": {"name": "id/qalice", "owner_policy": k_q_o["owner_pol"], "registration": q_reg}},
        "name": "id/qhost",
        "pin": q_hpin,
    }
    for aqu_idx, aqu_bad in enumerate([
        {123: 1},
        {("seallink/count", "mailbox:id/qalice:work", "calls", "term"): 1, "seallink/count|mailbox:id/qalice:work|calls|term": 1},
    ]):
        q_inv = sl.sign_envelope({
            "action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "msg-1"}, "executor": {"key": k_q_r["xonly"], "name": "id/qhost"},
            "exp": ch_q["now"] + 300, "genesis": genesis, "iat": ch_q["now"], "network": "main",
            "nonce": _h32(f"jq-n-{aqu_idx}"), "proof_path": [{"grant_id": q_gid, "issuance_txid": q_itx}],
            "target": "mailbox:id/qalice:work", "type": "seallink-invocation/1",
        }, [k_q_a["sk"]])
        j_qm = FencedJournal(_h32(f"jq-j-{aqu_idx}"), chain_scope=j_scope)
        p1_q = v.admit_and_reserve(q_inv, {"grants": [q_g], "manifests": {q_aman_h: q_aman}}, _clean_ch(ch_q), j_qm, q_ecfg, actual_message_meta={"folder": "Invoices"})
        assert p1_q.verdict == "ADMIT", p1_q
        q_rcpt = sl.sign_envelope({
            "action": "mail/read", "executor_name": "id/qhost", "genesis": genesis,
            "grant_id": p1_q.details["grant_id"], "invocation_id": p1_q.details["invocation_id"],
            "network": "main", "outcome": "executed", "recorded_at": int(ch_q["now"]), "result_sha256": _h32("jq-res"),
            "settlements": [{"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/qalice:work", "settled": "1", "unit": "calls", "window": "term"}],
            "tip_hash": ch_q["tip_hash"], "tip_height": ch_q["tip_height"], "type": "seallink-receipt/1",
        }, [k_q_r["sk"]])
        p2_q = v.commit_result(q_rcpt, j_qm, q_ecfg, invocation_id=p1_q.details["invocation_id"], grant_id=p1_q.details["grant_id"], actual_quota_usage=aqu_bad)
        assert (p2_q.verdict, p2_q.refusal_code) == ("REFUSE", "WIRE_MEMBER"), (aqu_idx, p2_q)

    print("seallink_verifier self_test PASS (15 Wave-2/4 regression suites: D18-DEC-2..7 + D18-B06..B12 + D18-H01..H09 + D18-M02..M14)")


if __name__ == "__main__":
    self_test()
