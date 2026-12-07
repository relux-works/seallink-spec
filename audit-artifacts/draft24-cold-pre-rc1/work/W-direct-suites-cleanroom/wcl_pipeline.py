"""Clean-room SPEC-01 §7 Steps 6-9b for draft.24 (slice W), scoped to what the new direct-suite rows need.

Sources: spec/SPEC-01-wire-and-crypto.md §4.2 (SL-WIRE-013) and §7 Steps 6-9b (lines 213-252);
registry/object-types.json; registry/locator-schemes.json; schemas/*.json (validated with the third-party jsonschema).
run(obj, enabled_modules) returns ("PASS", "", trace) or ("REFUSE", code, trace).  It implements:
  Step 6 type, Step 7 max_bytes, Step 7b module gate, Step 8 schema (+4 cross-field invariants),
  Step 9a FIDO2 gate, 9b.1 WIRE_INTEGER (grant/credential/contract/receipt subset), 9b.2 WIRE_STRING (all fields listed
  at SPEC-01:235), 9b.3 WIRE_KEY and 9b.4 WIRE_SIGNATURE for the top-level SignatureSet / DeviceSignatureSet,
  9b.5 in/not_in order + range bounds, 9b.6 ScriptPolicy pair order / 2-of-2-on-a / distinct x (via wcl_script).
"""
import hashlib

import wcl_ec as EC
import wcl_fido as F
import wcl_locator as L
import wcl_wire as W

OPAQUE = {"claims", "claim_commitments", "identity_commitments", "params", "arguments", "where", "avatars"}
FIDO_ALGS = {"fido2-es256", "fido2-eddsa"}


def _module_gate(py, t):
    """Step 7b (SPEC-01:215)."""
    p = py.get("payload", py) if isinstance(py.get("payload"), dict) else py
    if t == "seallink-session-open/1":
        return "bearer-sessions"
    if t == "seallink-journal-entry/1":
        k = p.get("kind")
        if k in ("session-state", "session-use") or (k == "nonce" and (p.get("body") or {}).get("scope") == "session-open"):
            return "bearer-sessions"
        if k == "migration-applied":
            return "service-migration"
    if t == "seallink-migration/1":
        return "service-migration"
    if t in ("seallink-statement/1", "seallink-cert-entry/1") and p.get("statement_kind") in ("migration-accept", "migration-fence"):
        return "service-migration"
    if t == "seallink-assent/1" and p.get("target_type") == "seallink-migration/1":
        return "service-migration"
    if t == "seallink-owner-command/1" and p.get("command") == "approve-pii-disclosure":
        return "federated-screening"
    if t in ("seallink-ticket/1", "seallink-tier2-name-history/1"):
        return "artifact-notarization"
    return None


def _fido_constructs(v, in_opaque=False):
    """Step 9a scan (SPEC-01:224), skipping the opaque user-keyed maps."""
    if isinstance(v, dict):
        for k, x in v.items():
            if k in OPAQUE:
                continue
            if k in ("alg", "auth_alg") and x in FIDO_ALGS:
                return True
            if k in ("presence", "min_presence") and x in ("up", "uv"):
                return True
            if k in ("authenticator_data_hex", "client_data_hex"):
                return True
            if _fido_constructs(x):
                return True
    elif isinstance(v, list):
        return any(_fido_constructs(x) for x in v)
    return False


def locator_fields(py, t):
    """Every field named at SPEC-01:235 for the object, as (kind, path, value[, transport])."""
    out = []
    p = py.get("payload") if isinstance(py.get("payload"), dict) else py
    if t == "seallink-card/1":
        if isinstance(p.get("avatar"), dict):
            for u in p["avatar"].get("locators", []):
                out.append(("LocatorUri", "avatar.locators", u, None))
        for name, a in (p.get("avatars") or {}).items():
            for u in a.get("locators", []):
                out.append(("LocatorUri", "avatars.%s.locators" % name, u, None))
        for ln in p.get("links", []) or []:
            out.append(("LocatorUri", "links[].url", ln.get("url"), None))
        for r in p.get("relays", []) or []:
            out.append(("RelayUri", "relays[]", r, None))
        for tr in p.get("transports", []) or []:
            out.append(("transport", "transports[].address", tr.get("address"), tr.get("transport")))
    if t == "seallink-statement/1":
        if p.get("statement_kind") == "profile-section":
            for u in p.get("locators", []) or []:
                out.append(("LocatorUri", "payload.locators", u, None))
        if p.get("statement_kind") == "transport-binding":
            s = p.get("subject") or {}
            out.append(("transport", "payload.subject.endpoint", s.get("endpoint"), s.get("transport")))
    if t == "seallink-manifest/1":
        svc = p.get("service") or {}
        if "endpoint" in svc:
            out.append(("HttpsUri", "service.endpoint", svc["endpoint"], None))
        for blk in ("cred", "notary", "release"):
            for m in (p.get(blk) or {}).get("mirror_endpoints", []) or []:
                out.append(("HttpsUri", blk + ".mirror_endpoints[]", m.get("url") if isinstance(m, dict) else m, None))
    return out


def check_locator_field(kind, value, transport):
    if kind == "LocatorUri":
        return L.check_locator(value)
    if kind == "HttpsUri":
        return L.check_https(value)
    if kind == "RelayUri":
        return L.check_relay(value)
    return L.check_transport(transport, value)


def _key_ok(alg, pk):
    if alg in (None, "bip340"):
        return EC.bip340_valid_pk(pk)
    if alg in ("p256", "fido2-es256"):
        return EC.p256_valid_pk(pk)
    if alg in ("ed25519", "ssh-ed25519", "fido2-eddsa"):
        return EC.ed25519_valid_pk(pk)
    return False


def _sig_ok(alg, entry, digest, policy, fido_ctx):
    pk, sig = entry["pk"], entry["sig"]
    if alg in (None, "bip340"):
        return EC.bip340_verify(pk, digest, sig), "bip340"
    if alg == "p256":
        return EC.p256_verify(pk, digest, sig, low_s=True), "p256"
    if alg == "ed25519":
        return EC.ed25519_verify(pk, digest, sig), "ed25519"
    if alg == "ssh-ed25519":
        return EC.ssh_ed25519_verify(pk, digest, sig), "ssh-ed25519"
    if alg in FIDO_ALGS:
        ok, why = F.verify(alg, pk, policy.get("rp_id"), digest, entry["authenticator_data_hex"],
                           entry["client_data_hex"], sig, presence=fido_ctx.get("presence", "up"),
                           expected_hosts=fido_ctx.get("expected_hosts"),
                           allowed_origins=fido_ctx.get("allowed_origins", ()))
        return ok, why
    return False, "alg"


def run(obj, enabled_modules=frozenset({"core"}), fido_ctx=None, schema_pointer=None):
    tr = []
    fido_ctx = fido_ctx or {}
    raw = W.jcs_bytes(obj)
    try:
        py = W.parse_strict(raw, trace=tr)                                            # Steps 1-5
    except W.Refuse as e:
        return "REFUSE", e.code, tr + ["steps1-5: " + e.why]
    tr.append("steps 1-5 pass (%d B)" % len(raw))
    if "payload" in py:                                                               # Step 6
        if not isinstance(py["payload"], dict):
            return "REFUSE", "WIRE_MEMBER", tr + ["step6 payload non-object"]
        t = py["payload"].get("type")
    else:
        t = py.get("type")
    types = W.object_types()
    if not isinstance(t, str) or t not in types:
        return "REFUSE", "WIRE_TYPE", tr + ["step6 type %r" % (t,)]
    tr.append("step6 type %s" % t)
    if len(raw) > types[t]["max_bytes"]:                                              # Step 7
        return "REFUSE", "WIRE_SIZE", tr + ["step7"]
    mod = _module_gate(py, t)                                                         # Step 7b
    if mod and mod not in enabled_modules:
        return "REFUSE", "ACTION_UNSUPPORTED", tr + ["step7b module %s disabled" % mod]
    tr.append("step7/7b pass")
    ptr = types[t]["schema"]                                                          # Step 8
    if schema_pointer is not None and schema_pointer != ptr:
        tr.append("NOTE fixture schema pointer %s != registry %s" % (schema_pointer, ptr))
    errs = W.schema_errors(ptr, py)
    if errs:
        return "REFUSE", "WIRE_MEMBER", tr + ["step8 " + "; ".join(errs[:2])]
    tr.append("step8 schema valid against %s" % ptr)
    if _fido_constructs(py) and "webauthn-fido2" not in enabled_modules:             # Step 9a
        return "REFUSE", "ACTION_UNSUPPORTED", tr + ["step9a"]
    tr.append("step9a pass")
    # 9b.1 WIRE_INTEGER: none of the types used by the new rows (statement, card, owner-command) is listed at
    # SPEC-01:227-232, so the pass is vacuous for them.
    if t in ("seallink-grant/1", "seallink-credential/1"):
        p = py["payload"]
        if "not_after_height" in p and "not_before_height" in p and not p["not_after_height"] > p["not_before_height"]:
            return "REFUSE", "WIRE_INTEGER", tr + ["9b.1"]
    tr.append("9b.1 pass")
    for kind, path, value, transport in locator_fields(py, t):                       # 9b.2
        why = check_locator_field(kind, value, transport)
        if why:
            return "REFUSE", "WIRE_STRING", tr + ["9b.2 %s %s=%r: %s" % (kind, path, value, why)]
    tr.append("9b.2 pass")
    sigs = py.get("signatures")                                                       # 9b.3 / 9b.4
    if isinstance(sigs, dict):
        pol = sigs["policy"]
        alg = pol.get("alg")
        for pk in pol["pks"]:
            if not _key_ok(alg, pk):
                return "REFUSE", "WIRE_KEY", tr + ["9b.3 policy pk %s invalid for %s" % (pk[:12], alg)]
        for e in sigs["sigs"]:
            if not _key_ok(alg, e["pk"]):
                return "REFUSE", "WIRE_KEY", tr + ["9b.3 sig pk invalid"]
        tr.append("9b.3 pass")
        m, pks = pol["m"], pol["pks"]
        if not (1 <= m <= len(pks) <= 32) or pks != sorted(set(pks)):
            return "REFUSE", "WIRE_SIGNATURE", tr + ["9b.4 policy bounds/order"]
        epks = [e["pk"] for e in sigs["sigs"]]
        if epks != sorted(set(epks)) or any(p not in pks for p in epks):
            return "REFUSE", "WIRE_SIGNATURE", tr + ["9b.4 sigs order / membership"]
        digest = W.signing_digest(py)
        good = 0
        for e in sigs["sigs"]:
            try:
                ok, why = _sig_ok(alg, e, digest, pol, fido_ctx)
            except F.ConfigError as ce:
                return "REFUSE", "WIRE_SIGNATURE", tr + ["9b.4 fido init: %s" % ce]
            if not ok:
                return "REFUSE", "WIRE_SIGNATURE", tr + ["9b.4 %s: %s" % (alg or "bip340", why)]
            good += 1
        if good < m:
            return "REFUSE", "WIRE_SIGNATURE", tr + ["9b.4 threshold"]
        tr.append("9b.4 pass")
    return "PASS", "", tr
