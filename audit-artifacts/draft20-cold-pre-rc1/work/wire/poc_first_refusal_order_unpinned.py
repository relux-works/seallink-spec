#!/usr/bin/env python3
"""poc_first_refusal_order_unpinned — CONFORMANCE.md §2.1 makes the SPEC-01 §7 step order a MUST ("return the first
failure"), but most adjacent step pairs between Step 7b and Step 10 are not pinned by any published vector.

Method (order-mutation): re-implements Tier1Verifier.verify_wire_bytes with a configurable order of the reference's own
check blocks (Step 7 size, 7b module gate, 8 schema+membership, 9a FIDO2 gate, 9b.1 WIRE_INTEGER, 9b.2 WIRE_STRING,
9b.3 WIRE_KEY, 9b.4 policy bounds + signatures, 9b.5 WIRE_CONSTRAINT, 9b.6 CHAIN_SCRIPT_UNSUPPORTED, 10 origin/guardian
invariants), monkeypatches it in-process and runs `tools/speclint.py --require-jsonschema --vectors-only` over all 9 suites
(read-only: no --emit-ndjson). "base" must pass with 0 errors (faithfulness control). A swapped adjacent pair that still
passes every vector is a precedence the vectors do not pin. Each run costs ~90 CPU-s.

Usage: python3 -B poc_first_refusal_order_unpinned.py [--repo PATH] [--pairs base,9b3<->9b4,7<->7b | all]
"""
import sys, os, io, contextlib, subprocess, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if "--_child" not in sys.argv:
    from wirelib import REPO
    pairs = "base,9b3<->9b4,7<->7b"
    if "--pairs" in sys.argv:
        pairs = sys.argv[sys.argv.index("--pairs") + 1]
    ALL = ["base", "7<->7b", "7b<->8", "8<->9a", "9a<->9b1", "9b1<->9b2", "9b2<->9b3", "9b3<->9b4", "9b4<->9b5", "9b5<->9b6", "9b6<->10"]
    todo = ALL if pairs == "all" else pairs.split(",")
    print(f"repo: {REPO}")
    for i, line in enumerate(open(os.path.join(REPO, "CONFORMANCE.md"), encoding="utf-8"), 1):
        if "Deterministic Refusal Ordering" in line:
            print(f"  CONFORMANCE.md:{i}: {line.strip()[:260]}")
            break
    res = {}
    for m in todo:
        t0 = time.time()
        p = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "--_child", m, "--repo", REPO], capture_output=True, text=True)
        out = p.stdout.strip().splitlines()
        rc_line = [l for l in out if l.strip().startswith("rc=")]
        killed = bool(rc_line) and not rc_line[0].strip().startswith("rc=0 errors=0")
        res[m] = (killed, out)
        print(f"  {m:10s} {'KILLED (a vector pins this precedence)' if killed else 'SURVIVES (no vector distinguishes the order)'}  [{time.time() - t0:.0f}s]")
        for l in out[1:4]:
            print("      " + l[:300])
    if "base" in res and res["base"][0]:
        print("NOT REPRODUCED: base order does not pass the vectors (harness not faithful)")
        sys.exit(1)
    surv = [m for m, (k, _) in res.items() if m != "base" and not k]
    if surv:
        print(f"CONFIRMED: base order passes all vectors and the adjacent-step swaps {surv} also pass every published vector, so the "
              f"MUST first-refusal precedence between those steps is unpinned")
        sys.exit(0)
    print("NOT REPRODUCED: every tested swap is killed by a vector")
    sys.exit(1)

from wirelib import REPO  # noqa: E402  (child)
CLONE = REPO
MUT = sys.argv[sys.argv.index("--_child") + 1]
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

BASE = ["size7", "mod7b", "schema8", "fido9a", "int", "str", "key", "sigpol", "sigcrypto", "con", "script", "step10"]
SWAPS = {
    "base": None,
    "7<->7b": ("size7", "mod7b"),
    "7b<->8": ("mod7b", "schema8"),
    "8<->9a": ("schema8", "fido9a"),
    "9a<->9b1": ("fido9a", "int"),
    "9b1<->9b2": ("int", "str"),
    "9b2<->9b3": ("str", "key"),
    "9b3<->9b4": ("key", "sigpol"),
    "9b4pol<->crypto": ("sigpol", "sigcrypto"),
    "9b4<->9b5": ("sigcrypto", "con"),
    "9b5<->9b6": ("con", "script"),
    "9b6<->10": ("script", "step10"),
}
order = list(BASE)
if SWAPS[MUT]:
    a, b = SWAPS[MUT]
    i, j = order.index(a), order.index(b)
    order[i], order[j] = order[j], order[i]

_orig_pre = sv.Tier1Verifier._check_wire_semantics_pre_key
_orig_post = sv.Tier1Verifier._check_wire_semantics_post_key


def _int_code(self, obj):
    return "WIRE_INTEGER" if _orig_pre(self, obj) in ("WIRE_INTEGER", "WIRE_MEMBER") and _only_int(self, obj) else _only_int(self, obj)


def _only_int(self, obj):
    """Integer pass alone: pre_key returns the integer code first; any non-WIRE_STRING result is from the integer pass."""
    r = _orig_pre(self, obj)
    return r if r not in (None, "WIRE_STRING") else None


def _only_str(self, obj):
    """String (LocatorUri/HttpsUri/RelayUri) pass alone — verbatim copy of the second half of _check_wire_semantics_pre_key."""
    payload = obj["payload"] if ("payload" in obj and isinstance(obj["payload"], dict)) else obj
    t = payload.get("type")
    if t == "seallink-card/1":
        locs = []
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
        if any(not sv._validate_locator_uri_step9b(u) for u in locs):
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
                if any(not isinstance(m, dict) or not isinstance(m.get("url"), str) or not sl.validate_https_uri(m["url"]) for m in rb_obj["mirror_endpoints"]):
                    return "WIRE_STRING"
    elif t == "seallink-statement/1":
        plocs = payload.get("locators")
        if isinstance(plocs, list) and any(not isinstance(u, str) or not sv._validate_locator_uri_step9b(u) for u in plocs):
            return "WIRE_STRING"
    return None


def _split_post(self, obj, bad_script):
    """Split _check_wire_semantics_post_key into (constraint, script, step10) codes."""
    r_no = _orig_post(self, obj, False)
    con = "WIRE_CONSTRAINT" if r_no == "WIRE_CONSTRAINT" else None
    payload = obj["payload"] if ("payload" in obj and isinstance(obj["payload"], dict)) else obj
    t = payload.get("type")
    script = None
    if bad_script:
        script = "CHAIN_SCRIPT_UNSUPPORTED"
    elif t == "seallink-tier2-name-history/1" and r_no == "CHAIN_SCRIPT_UNSUPPORTED":
        script = "CHAIN_SCRIPT_UNSUPPORTED"
    step10 = None
    if t in ("seallink-origin/1", "seallink-guardian-roster/1") and r_no not in (None, "WIRE_CONSTRAINT"):
        step10 = r_no
    return con, script, step10


def patched(self, raw, schema_validator_fn=None, max_bytes_override=None, allow_untyped=False, allowed_fido2_origins=None):
    max_b = max_bytes_override if max_bytes_override is not None else 1048576
    ok, res = sl.jcs_validate(raw, max_bytes=max_b)
    if not ok:
        return False, res
    obj = res
    reg = sv.registered_types()
    if "payload" in obj:
        if not isinstance(obj["payload"], dict):
            return False, "WIRE_MEMBER"
        obj_type = obj["payload"].get("type") if "type" in obj["payload"] else obj.get("type")
    else:
        obj_type = obj.get("type")
    typed = False
    if obj_type is None:
        if not allow_untyped:
            return False, "WIRE_TYPE"
    else:
        if not isinstance(obj_type, str) or obj_type not in reg:
            return False, "WIRE_TYPE"
        typed = True
    root_type_w = sl._extract_root_type(obj)
    state = {}

    def keyflags():
        if "kf" not in state:
            state["kf"] = sv._collect_curve_key_errors(obj, None, root_type_w)
        return state["kf"]

    def step(name):
        if name == "size7":
            if typed and len(raw) > reg[obj_type]["max_bytes"]:
                return "WIRE_SIZE"
        elif name == "mod7b":
            if typed:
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
                    return "ACTION_UNSUPPORTED"
        elif name == "schema8":
            if obj_type in reg:
                if schema_validator_fn is not None:
                    err = schema_validator_fn(reg[obj_type]["schema"], obj)
                    if err is not None:
                        return err
                elif self.enforce_schemas:
                    err = sv.validate_against_schema(reg[obj_type]["schema"], obj, require_jsonschema=self.require_jsonschema)
                    if err is not None:
                        return err
                    if obj_type == "seallink-invocation/1":
                        act = obj["payload"].get("action")
                        act_prof = sv.ACTION_PROFILES.get(act)
                        if act_prof is not None and "args_schema" in act_prof:
                            aerr = sv.validate_against_schema(act_prof["args_schema"], obj["payload"].get("arguments"), require_jsonschema=self.require_jsonschema)
                            if aerr is not None:
                                return aerr
            return self._check_wire_semantics_step8_member(obj)
        elif name == "fido9a":
            if "webauthn-fido2" not in self.enabled_modules and sv._uses_webauthn_fido2(obj, None, root_type_w):
                return "ACTION_UNSUPPORTED"
        elif name == "int":
            return _only_int(self, obj)
        elif name == "str":
            return _only_str(self, obj)
        elif name == "key":
            if keyflags()[0]:
                return "WIRE_KEY"
        elif name == "sigpol":
            if keyflags()[1]:
                return "WIRE_SIGNATURE"
        elif name == "sigcrypto":
            if "signatures" in obj or "guardian_approvals" in obj:
                if (
                    obj_type in ("seallink-auth-challenge/1", "seallink-auth-upgrade/1")
                    and "signatures" in obj
                    and obj["payload"].get("auth_alg") in sl.FIDO2_ALGS
                    and obj["payload"].get("rp_id") != obj["signatures"].get("policy", {}).get("rp_id")
                ):
                    return "WIRE_SIGNATURE"
                eff = (self.allowed_fido2_origins | frozenset(allowed_fido2_origins)) if allowed_fido2_origins else self.allowed_fido2_origins
                ok_sig, sig_code = sl.verify_envelope_signatures(obj, allowed_origins=eff, allow_http_localhost=self.allow_http_localhost)
                if not ok_sig:
                    return sig_code
        elif name in ("con", "script", "step10"):
            if "post" not in state:
                state["post"] = _split_post(self, obj, keyflags()[2])
            return state["post"][("con", "script", "step10").index(name)]
        return None

    for nm in order:
        try:
            code = step(nm)
        except Exception as exc:  # a reordered step may meet a shape the original order had already rejected
            return False, f"EXC:{type(exc).__name__}"
        if code:
            return False, code
    return True, obj


sv.Tier1Verifier.verify_wire_bytes = patched
import speclint  # noqa: E402

sys.argv = ["speclint.py", "--require-jsonschema", "--vectors-only"]
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    try:
        rc = speclint.main()
    except SystemExit as e:
        rc = e.code
out = buf.getvalue()
errs = [l for l in out.splitlines() if l.startswith("ERROR:")]
print(f"MUTANT {MUT:16s} order={'>'.join(order)}")
print(f"  rc={rc} errors={len(errs)}")
for l in errs[:6]:
    print("   ", l[:300])
