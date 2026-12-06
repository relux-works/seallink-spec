"""Clean-room SPEC-01 §7 wire pipeline (Steps 1-10) for the direct-suite objects (slice A, draft.23).

Implements, from SPEC-01 text: Steps 1-5 (cl23_wire.parse_strict), Step 6 type, Step 7 per-type max_bytes, Step 7b module
type gate, Step 8 closed schema + the 4 cross-field invariants, Step 9a FIDO2 gate, Step 9b.1 WIRE_INTEGER (grant /
contract / credential / guardian-policy bounds), 9b.3 WIRE_KEY (signature-set keys, ScriptPolicy keys, x25519),
9b.4 WIRE_SIGNATURE (policy bounds, ordering, cryptographic self-consistency incl. SSHSIG and webauthn-fido2),
9b.5 WIRE_CONSTRAINT (in/not_in order, range bounds, allowed_where_predicates, quota tuple dedup), 9b.6
CHAIN_SCRIPT_UNSUPPORTED (ScriptPolicy semantic checks), and Step 10 origin/roster structural invariants (subset).
9b.2 (LocatorUri SSRF) is not needed by any direct-suite object and is not implemented.
No implementation code was read.
"""
import json

import cl23_ec as EC
import cl23_fido as FIDO
import cl23_wire as W
from cl23_wire import Refuse

_TYPES = None
_ACTIONS = None


def types_registry():
    global _TYPES
    if _TYPES is None:
        _TYPES = {t["type"]: t for t in json.load(open("registry/object-types.json", encoding="utf-8"))["types"]}
    return _TYPES


def actions_registry():
    global _ACTIONS
    if _ACTIONS is None:
        r = json.load(open("registry/actions.json", encoding="utf-8"))
        acts = r.get("actions", r)
        _ACTIONS = {a["action"]: a for a in acts} if isinstance(acts, list) else acts
    return _ACTIONS


FIDO_ALGS = ("fido2-es256", "fido2-eddsa")


def _walk(o, path=()):
    yield path, o
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, path + (i,))


OPAQUE = {"claims", "claim_commitments", "identity_commitments", "params", "arguments", "where", "avatars"}


def _walk_skip_opaque(o, path=()):
    yield path, o
    if isinstance(o, dict):
        for k, v in o.items():
            if k in OPAQUE:
                continue
            yield from _walk_skip_opaque(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk_skip_opaque(v, path + (i,))


def _fido_present(obj):
    for _, v in _walk_skip_opaque(obj):
        if isinstance(v, dict):
            if v.get("alg") in FIDO_ALGS or v.get("auth_alg") in FIDO_ALGS:
                return True
            if v.get("presence") in ("up", "uv") or v.get("min_presence") in ("up", "uv"):
                return True
            if "authenticator_data_hex" in v or "client_data_hex" in v:
                return True
    return False


def _key_ok(alg, k):
    if alg in (None, "bip340"):
        return EC.bip340_valid_pk(k)
    if alg in ("p256", "fido2-es256"):
        return EC.p256_valid_pk(k)
    if alg in ("ed25519", "ssh-ed25519", "fido2-eddsa"):
        return EC.ed25519_valid_pk(k)
    return False


def _script_policy_keys(sp):
    keys = []
    if not isinstance(sp, dict):
        return keys
    if sp.get("kind") == "key":
        keys.append(sp.get("pk"))
    elif sp.get("kind") == "multisig":
        keys.extend(sp.get("pks", []))
    elif sp.get("kind") == "branch":
        for v in (sp.get("keys") or {}).values():
            if isinstance(v, str):
                keys.append(v)
            elif isinstance(v, dict):
                keys.extend(v.get("pks", []))
    return keys


def _is_script_policy(v):
    return isinstance(v, dict) and v.get("kind") in ("key", "multisig", "branch")


def _sig_sets(obj):
    """Yield (path, signatures_block, digest) for every signed envelope (signatures / guardian_approvals)."""
    out = []
    if W.is_signed(obj):
        payload = obj["payload"]
        dig = W.htag(payload["type"], W.jcs_bytes(payload))
        if "signatures" in obj:
            out.append((("signatures",), obj["signatures"], dig))
        for i, ga in enumerate(obj.get("guardian_approvals", []) or []):
            ad = W.htag("seallink-guardian-approval/1", dig + int(ga["slot"]).to_bytes(4, "big") + ga["guardian_name"].encode())
            out.append((("guardian_approvals", i, "signatures"), ga["signatures"], ad))
    return out


def verify_sigset(sigs_block, digest, why):
    pol = sigs_block.get("policy", {})
    alg = pol.get("alg")
    m, pks = pol.get("m"), pol.get("pks", [])
    if not (isinstance(m, int) and 1 <= m <= len(pks) <= 32):
        why.append("policy bounds")
        return False
    if any(not (pks[i] < pks[i + 1]) for i in range(len(pks) - 1)):
        why.append("policy pks not strictly ascending")
        return False
    sl = sigs_block.get("sigs", [])
    if any(not (sl[i]["pk"] < sl[i + 1]["pk"]) for i in range(len(sl) - 1)):
        why.append("sigs not strictly ascending by pk")
        return False
    good = 0
    for s in sl:
        if s["pk"] not in pks:
            why.append("sig pk not in policy")
            return False
        if alg in (None, "bip340"):
            ok = EC.bip340_verify(s["pk"], digest, s["sig"])
        elif alg == "p256":
            ok = EC.p256_verify(s["pk"], digest, s["sig"], low_s=True)
        elif alg == "ed25519":
            ok = EC.ed25519_verify(s["pk"], digest, s["sig"])
        elif alg == "ssh-ed25519":
            ok = EC.ssh_ed25519_verify(s["pk"], digest, s["sig"])
        elif alg in FIDO_ALGS:
            ok, r = FIDO.fido2_verify(alg, s["pk"], pol.get("rp_id"), digest, s["authenticator_data_hex"],
                                      s["client_data_hex"], s["sig"], presence=pol.get("presence", "up"))
            if not ok:
                why.append("fido2: " + r)
        else:
            ok = False
        if not ok:
            why.append("signature does not verify (%s)" % (alg or "bip340"))
            return False
        good += 1
    if good < m:
        why.append("threshold %d < m=%d" % (good, m))
        return False
    return True


def _predicates(cap):
    return (cap.get("where") or {}).items()


def wire_pipeline(raw_or_obj, enabled_modules=("core",), schema_pointer=None, expected_type=None, trace=None):
    """Run SPEC-01 §7 Steps 1-10 on raw bytes (or a decoded object, canonicalized first).  Returns None on success,
    else the refusal code.  `trace` (list) receives the failing step/reason."""
    tr = trace if trace is not None else []
    try:
        raw = raw_or_obj if isinstance(raw_or_obj, (bytes, bytearray)) else W.jcs_bytes(raw_or_obj)
        obj = W.parse_strict(bytes(raw))                               # Steps 1-5
        if "payload" in obj:                                           # Step 6
            if not isinstance(obj["payload"], dict):
                raise Refuse("WIRE_MEMBER", "payload non-object")
            t = obj["payload"].get("type")
        else:
            t = obj.get("type")
        reg = types_registry()
        if not isinstance(t, str) or t not in reg or (expected_type and t != expected_type):
            raise Refuse("WIRE_TYPE", "type %r" % t)
        if len(raw) > reg[t]["max_bytes"]:                             # Step 7
            raise Refuse("WIRE_SIZE", "max_bytes")
        mods = set(enabled_modules)                                    # Step 7b
        gated = {"seallink-session-open/1": "bearer-sessions", "seallink-migration/1": "service-migration",
                 "seallink-ticket/1": "artifact-notarization", "seallink-tier2-name-history/1": "artifact-notarization"}
        if t in gated and gated[t] not in mods:
            raise Refuse("ACTION_UNSUPPORTED", "7b")
        v = W.validator_for(schema_pointer or reg[t]["schema"])        # Step 8
        errs = sorted(v.iter_errors(obj), key=lambda e: list(e.path))
        if errs:
            raise Refuse("WIRE_MEMBER", "schema: %s at %s" % (errs[0].message[:120], list(errs[0].path)))
        if "webauthn-fido2" not in mods and _fido_present(obj):        # Step 9a
            raise Refuse("ACTION_UNSUPPORTED", "9a")
        p = obj["payload"] if "payload" in obj else obj                # Step 9b.1 WIRE_INTEGER (subset)
        if t == "seallink-grant/1":
            if p.get("not_after_height", 0) <= p.get("not_before_height", -1):
                raise Refuse("WIRE_INTEGER", "grant window")
            rev = p.get("revocation") or {}
            if rev.get("mode") == "window_only" and p["not_after_height"] - p["not_before_height"] > 12:
                raise Refuse("WIRE_INTEGER", "window_only > 12")
        if t == "seallink-credential/1" and "not_after_height" in p and p["not_after_height"] <= p.get("not_before_height", -1):
            raise Refuse("WIRE_INTEGER", "credential window")
        gp = p.get("guardian_policy") if t == "seallink-origin/1" else (p if t == "seallink-guardian-roster/1" else None)
        if gp:
            check_guardian_integer(gp)
        for path, val in _walk_skip_opaque(obj):                       # Step 9b.3 WIRE_KEY
            if isinstance(val, dict) and "policy" in val and "sigs" in val:
                alg = val["policy"].get("alg")
                for k in val["policy"].get("pks", []):
                    if not _key_ok(alg, k):
                        raise Refuse("WIRE_KEY", "policy key %s.. (%s)" % (k[:10], alg))
            if _is_script_policy(val):
                for k in _script_policy_keys(val):
                    if not (isinstance(k, str) and EC.secp_compressed_valid(k)):
                        raise Refuse("WIRE_KEY", "script key")
        for path, blk, dig in _sig_sets(obj):                          # Step 9b.4 WIRE_SIGNATURE
            why = []
            if not verify_sigset(blk, dig, why):
                raise Refuse("WIRE_SIGNATURE", "; ".join(why))
        if "guardian_approvals" in obj:
            slots = [g["slot"] for g in obj["guardian_approvals"]]
            if any(not (slots[i] < slots[i + 1]) for i in range(len(slots) - 1)):
                raise Refuse("WIRE_SIGNATURE", "guardian slots order")
        acts = actions_registry()                                      # Step 9b.5 WIRE_CONSTRAINT
        for cap in p.get("capabilities", []) if isinstance(p, dict) else []:
            for k, pred in _predicates(cap):
                for op, opnd in pred.items():
                    if op in ("in", "not_in") and any(not (opnd[i].encode("utf-16-be") < opnd[i + 1].encode("utf-16-be"))
                                                      for i in range(len(opnd) - 1)):
                        raise Refuse("WIRE_CONSTRAINT", "unsorted %s operand" % op)
                    if op == "range" and int(opnd[0]) > int(opnd[1]):
                        raise Refuse("WIRE_CONSTRAINT", "range min > max")
                    a = acts.get(cap.get("action"))
                    if a is not None:
                        awp = a.get("allowed_where_predicates", {})
                        allowed = awp.get(k, []) if isinstance(awp, dict) else awp
                        if op not in allowed:
                            raise Refuse("WIRE_CONSTRAINT", "predicate %s not allowed for %s.%s" % (op, cap.get("action"), k))
            qs = [tuple(q.get(x) for x in ("kind", "resource", "unit", "window")) for q in cap.get("quotas", [])]
            if len(qs) != len(set(qs)):
                raise Refuse("WIRE_CONSTRAINT", "duplicate quota tuple")
        for path, val in _walk_skip_opaque(obj):                       # Step 9b.6 CHAIN_SCRIPT_UNSUPPORTED
            if _is_script_policy(val):
                why = check_script_policy(val)
                if why:
                    raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", why)
        if gp:                                                         # Step 10 (guardian subset)
            check_guardian_step10(gp)
        return None
    except Refuse as r:
        tr.append(r.why)
        return r.code


def check_guardian_integer(gp):
    """SPEC-01:229 (9b.1) for origin guardian_policy / guardian-roster."""
    rs = gp.get("revision_size")
    if not (isinstance(rs, int) and 1 <= rs <= 8):
        raise Refuse("WIRE_INTEGER", "revision_size")
    q = gp.get("quorums", {})
    order = ["routine_read", "effect_grant", "contract_assent", "custody_change"]
    req = []
    for k in order:
        e = q.get(k)
        if e is None:
            continue
        if not (1 <= e["num"] <= e["den"] <= 8):
            raise Refuse("WIRE_INTEGER", "quorum num/den")
        if not (1 <= e["min"] <= rs):
            raise Refuse("WIRE_INTEGER", "quorum min")
        req.append(max(e["min"], -(-e["num"] * rs // e["den"])))
    if any(req[i] > req[i + 1] for i in range(len(req) - 1)):
        raise Refuse("WIRE_INTEGER", "quorum monotonicity")
    slots = gp.get("slots", [])
    if len(slots) != rs:
        raise Refuse("WIRE_INTEGER", "len(slots) != revision_size")
    if sorted(s.get("slot") for s in slots) != list(range(1, rs + 1)):
        raise Refuse("WIRE_INTEGER", "slot numbers")


def _x(k):
    return k[2:] if isinstance(k, str) and len(k) == 66 else k


def check_guardian_step10(gp, prev_roster=None):
    """SPEC-01:250-252 Step 10 for guardian_policy / roster: disjointness, both_of_2(disposer, arbiter), distinct outpoints."""
    d, a, c = gp.get("disposer_pk"), gp.get("arbiter_pk"), gp.get("challenger_pk")
    if d and a and _x(d) == _x(a):
        raise Refuse("ORIGIN_UNVERIFIED", "disposer == arbiter x-coordinate")
    if d and c and _x(d) == _x(c):
        raise Refuse("ORIGIN_UNVERIFIED", "disposer == challenger x-coordinate")
    want = {"kind": "branch", "template": "both_of_2", "keys": dict(zip(("a", "b"), sorted([d, a])))} if d and a else None
    pols = []
    if "roster_seal" in gp:
        pols.append(gp["roster_seal"].get("script_policy"))
    if "next_roster_policy" in gp:
        pols.append(gp["next_roster_policy"])
    for s in gp.get("slots", []):
        if "new_vacant_policy" in s:
            pols.append(s["new_vacant_policy"])
    for pol in pols:
        if want is not None and W.jcs(pol) != W.jcs(want):
            raise Refuse("CHAIN_SCRIPT_UNSUPPORTED", "policy != both_of_2(disposer, arbiter)")
    outs = []
    if "roster_seal" in gp:
        outs.append((gp["roster_seal"]["txid"], gp["roster_seal"]["vout"]))
    for s in gp.get("slots", []):
        if "vacant_utxo" in s:
            outs.append((s["vacant_utxo"]["txid"], s["vacant_utxo"]["vout"]))
    if len(outs) != len(set(outs)):
        raise Refuse("ORIGIN_UNVERIFIED", "duplicate outpoints")
    vouts = [gp["next_roster_vout"]] if "next_roster_vout" in gp else []
    vouts += [s["new_vacant_vout"] for s in gp.get("slots", []) if "new_vacant_vout" in s]
    if len(vouts) != len(set(vouts)):
        raise Refuse("ORIGIN_UNVERIFIED", "duplicate declared vouts")


def check_script_policy(sp):
    """SPEC-01:248 / SPEC-02 §3.1 semantic checks; returns a reason string or None."""
    keys = []
    if sp["kind"] == "key":
        keys = [sp["pk"]]
    elif sp["kind"] == "multisig":
        pks = sp["pks"]
        if not (1 <= sp["m"] <= len(pks) <= 15):
            return "multisig bounds"
        if any(not (pks[i] < pks[i + 1]) for i in range(len(pks) - 1)):
            return "multisig pks order"
        keys = list(pks)
    elif sp["kind"] == "branch":
        ks = sp.get("keys", {})
        tpl = sp.get("template")

        def spec_keys(v):
            if isinstance(v, str):
                return [v]
            pk = v["pks"]
            if not (2 <= len(pk) <= 5 and 1 <= v["m"] <= len(pk)):
                raise ValueError("BranchKeySpec bounds")
            if any(not (pk[i] < pk[i + 1]) for i in range(len(pk) - 1)):
                raise ValueError("BranchKeySpec order")
            return list(pk)

        def canon(v):
            return v if isinstance(v, str) else W.jcs(v)
        try:
            if tpl in ("either_of_2", "both_of_2", "arbiter_or_both"):
                if not canon(ks["a"]) < canon(ks["b"]):
                    return "pair order a < b"
            if tpl == "either_of_2" and isinstance(ks["a"], dict) and ks["a"].get("m") == 2 and len(ks["a"].get("pks", [])) == 2:
                return "either_of_2 with 2-of-2 BranchKeySpec on branch a"
            for v in ks.values():
                keys.extend(spec_keys(v))
        except ValueError as e:
            return str(e)
    xs = [k[2:] for k in keys]
    if len(xs) != len(set(xs)):
        return "duplicate x-coordinates"
    return None
